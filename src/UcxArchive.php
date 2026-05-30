<?php

/**
 * Unicodex UCX SDK — 归档句柄（SDK-API.md §3 / §4）
 *
 * open()/openBytes() 返回的句柄，持有解析后的 codex/structure/manifest，
 * 可按需读取条目、做完整性校验、签名验证与解密。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx;

use Unicodex\Ucx\Crypto\Decryptor;
use Unicodex\Ucx\Exception\InvalidFormatException;
use Unicodex\Ucx\Exception\IoException;
use Unicodex\Ucx\Exception\NotFoundException;
use Unicodex\Ucx\Exception\ParseException;
use Unicodex\Ucx\Internal\Blake3;
use Unicodex\Ucx\Internal\Verifier;
use Unicodex\Ucx\Internal\ZipReader;
use Unicodex\Ucx\Model\Chapter;
use Unicodex\Ucx\Model\Codex;
use Unicodex\Ucx\Model\IntegrityEntry;
use Unicodex\Ucx\Model\IntegrityResult;
use Unicodex\Ucx\Model\Manifest;
use Unicodex\Ucx\Model\SignatureResult;
use Unicodex\Ucx\Model\Structure;
use Unicodex\Ucx\Model\StructureNode;

/** 已打开的 .ucx 归档。 */
final class UcxArchive
{
    private function __construct(
        private readonly ZipReader $zip,
        public readonly Codex $codex,
        public readonly Structure $structure,
        public readonly Manifest $manifest,
        public readonly ?string $filePath,
    ) {
    }

    // ------------------------------------------------------------------
    // §4.1 打开与解析
    // ------------------------------------------------------------------

    /**
     * 从磁盘路径打开 .ucx。
     *
     * @throws IoException 读文件失败
     * @throws InvalidFormatException 非 ZIP / mimetype 不符 / MAJOR>1
     * @throws ParseException JSON / MANIFEST 解析失败
     */
    public static function open(string $path): self
    {
        $data = @file_get_contents($path);
        if ($data === false) {
            throw new IoException("failed to read file: {$path}");
        }
        return self::fromBytes($data, $path);
    }

    /**
     * 从内存字节打开 .ucx。
     *
     * @throws InvalidFormatException
     * @throws ParseException
     */
    public static function openBytes(string $data): self
    {
        return self::fromBytes($data, null);
    }

    /** 内部：从字节构建归档（含全部解析与校验）。 */
    private static function fromBytes(string $data, ?string $path): self
    {
        $zip = new ZipReader($data);          // 校验 ZIP magic@0
        $zip->assertMimetype();               // 校验 mimetype 第一条目

        // 解析 MANIFEST.MF。
        $manifestText = $zip->read(Constants::PATH_MANIFEST);
        $manifest = Manifest::parse($manifestText);

        // 解析 codex.json。
        $codex = Codex::fromArray(self::decodeJson($zip->read(Constants::PATH_CODEX), 'codex.json'));

        // 解析 struct.json。
        $structure = Structure::fromArray(self::decodeJson($zip->read(Constants::PATH_STRUCT), 'struct.json'));

        return new self($zip, $codex, $structure, $manifest, $path);
    }

    /**
     * 宽松 JSON 解码（未知字段保留在数组里，缺失字段交给模型处理）。
     *
     * @return array<string,mixed>
     * @throws ParseException 解码失败
     */
    private static function decodeJson(string $json, string $what): array
    {
        $decoded = json_decode($json, true);
        if (!is_array($decoded)) {
            throw new ParseException("failed to parse JSON: {$what}");
        }
        /** @var array<string,mixed> $decoded */
        return $decoded;
    }

    // ------------------------------------------------------------------
    // §4.2 元数据与结构
    // ------------------------------------------------------------------

    /**
     * 深度优先扁平化所有叶子（章节），按文档顺序。
     *
     * @return Chapter[]
     */
    public function chapters(): array
    {
        $out = [];
        foreach ($this->structure->nodes as $node) {
            self::collectChapters($node, $out);
        }
        return $out;
    }

    /**
     * @param Chapter[] &$out
     */
    private static function collectChapters(StructureNode $node, array &$out): void
    {
        if ($node->isLeaf()) {
            $file = (string) $node->file;
            $out[] = new Chapter($node->title, $file, 'content/' . $file);
            return;
        }
        foreach ($node->children ?? [] as $child) {
            self::collectChapters($child, $out);
        }
    }

    /**
     * 归档内全部条目名（按归档顺序）。
     *
     * @return string[]
     */
    public function listFiles(): array
    {
        return $this->zip->names();
    }

    // ------------------------------------------------------------------
    // §4.3 章节读取
    // ------------------------------------------------------------------

    /**
     * 读 content/{file} 的原始字节（可能是 UCXE 密文）。
     *
     * @throws NotFoundException 条目不存在
     */
    public function readChapter(string $file): string
    {
        return $this->zip->read('content/' . $file);
    }

    /** readChapter 的 UTF-8 解码便捷方法。 */
    public function readChapterText(string $file): string
    {
        return $this->readChapter($file);
    }

    /** content/{file} 前 4 字节是否 == UCXE magic。 */
    public function isChapterEncrypted(string $file): bool
    {
        $bytes = $this->zip->read('content/' . $file);
        return Ucx::isUcxe($bytes);
    }

    // ------------------------------------------------------------------
    // §4.4 完整性校验
    // ------------------------------------------------------------------

    /**
     * 对每个 manifest 条目：BLAKE3(解压字节)→Base64→比对 digest。
     */
    public function verifyIntegrity(): IntegrityResult
    {
        $entries = [];
        $allValid = true;
        foreach ($this->manifest->entries as $entry) {
            $expected = $entry->digest;
            try {
                $bytes = $this->zip->read($entry->name);
                $actual = base64_encode(Blake3::hash($bytes));
            } catch (\Throwable) {
                // 条目缺失等：标记为无效。
                $actual = '';
            }
            $valid = ($actual !== '' && hash_equals($expected, $actual));
            if (!$valid) {
                $allValid = false;
            }
            $entries[] = new IntegrityEntry($entry->name, $expected, $actual, $valid);
        }
        return new IntegrityResult($allValid, $entries);
    }

    // ------------------------------------------------------------------
    // §4.5 签名验证
    // ------------------------------------------------------------------

    /**
     * Layer1(SF/EC Ed25519) + Layer2(签名块 Ed25519)，按 UCX-FORMAT §6。
     *
     * @throws \Unicodex\Ucx\Exception\UnsupportedException 缺 ext-sodium 时
     */
    public function verifySignatures(): SignatureResult
    {
        return Verifier::verify($this->zip);
    }

    // ------------------------------------------------------------------
    // §4.6 便捷解密
    // ------------------------------------------------------------------

    /**
     * 读 content/{file} 并用直接密钥解密。
     *
     * @param string $key 32 字节密钥
     */
    public function readChapterDecryptedWithKey(string $file, string $key): string
    {
        $bytes = $this->readChapter($file);
        return Decryptor::decryptWithKey($bytes, $key);
    }

    /**
     * 读 content/{file} 并用口令解密。
     */
    public function readChapterDecryptedWithPassphrase(string $file, string $passphrase): string
    {
        $bytes = $this->readChapter($file);
        return Decryptor::decryptWithPassphrase($bytes, $passphrase);
    }
}
