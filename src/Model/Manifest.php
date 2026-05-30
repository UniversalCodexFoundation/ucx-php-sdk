<?php

/**
 * Unicodex UCX SDK — MANIFEST 模型与解析器（SDK-API.md §3 / UCX-FORMAT §3）
 *
 * MANIFEST.MF 是 RFC-822 风格的文本：段之间用空行分隔，行格式为「Key: Value」，
 * 解析器在「冒号 + 空格」处切分（即第一个 ": "）。第一段是 main 段，之后每段
 * 描述一个文件。摘要值是 Base64-standard(padded) 的原始 BLAKE3（非 hex）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

use Unicodex\Ucx\Constants;
use Unicodex\Ucx\Exception\InvalidFormatException;
use Unicodex\Ucx\Exception\ParseException;

/** 解析后的 MANIFEST.MF。 */
final class Manifest
{
    /**
     * @param ManifestEntry[] $entries per-file 记录列表
     */
    public function __construct(
        /** 始终 "1.0"。 */
        public readonly string $manifestVersion,
        /** 例如 "1.0"。 */
        public readonly string $ucxVersion,
        /** 可选生成器标识。 */
        public readonly ?string $createdBy,
        /** "BLAKE3"|"SHA256"|"SHA512"（参考实现只产出 BLAKE3）。 */
        public readonly string $hashAlgorithm,
        public readonly array $entries,
    ) {
    }

    /**
     * 解析 MANIFEST.MF 文本。
     *
     * @param string $text MANIFEST.MF 的完整解压字节
     * @throws ParseException 缺少必填字段或格式非法
     * @throws InvalidFormatException UCX 主版本 > 1
     */
    public static function parse(string $text): self
    {
        // 统一换行：去掉 \r，便于按 "\n\n" 切段。原始 builder 用 \n 行尾。
        $normalized = str_replace("\r\n", "\n", $text);
        // 按空行切分为若干段。trailing 空段忽略。
        $sections = preg_split("/\n\n+/", trim($normalized, "\n"));
        if ($sections === false || count($sections) === 0) {
            throw new ParseException('empty MANIFEST.MF');
        }

        // ---- main 段 ----
        $main = self::parseSection($sections[0]);
        $manifestVersion = $main['Manifest-Version'] ?? null;
        $ucxVersion = $main['UCX-Version'] ?? null;
        $hashAlgorithm = $main['Hash-Algorithm'] ?? null;
        $createdBy = $main['Created-By'] ?? null;

        if ($manifestVersion === null) {
            throw new ParseException('MANIFEST.MF missing Manifest-Version');
        }
        if ($ucxVersion === null) {
            throw new ParseException('MANIFEST.MF missing UCX-Version');
        }
        if ($hashAlgorithm === null) {
            throw new ParseException('MANIFEST.MF missing Hash-Algorithm');
        }

        // 解析器拒绝 MAJOR > 1 的归档（UCX-FORMAT §3.1）。
        $major = (int) explode('.', $ucxVersion)[0];
        if ($major > Constants::SUPPORTED_UCX_MAJOR) {
            throw new InvalidFormatException("unsupported UCX major version: {$ucxVersion}");
        }

        // ---- per-file 段 ----
        $entries = [];
        for ($i = 1; $i < count($sections); $i++) {
            $fields = self::parseSection($sections[$i]);
            if (!isset($fields['Name'])) {
                // 跳过没有 Name 的杂段（容错）。
                continue;
            }
            $name = $fields['Name'];
            $size = isset($fields['Size']) ? (int) $fields['Size'] : 0;
            // 摘要字段名形如 "{ALGO}-Digest"，例如 "BLAKE3-Digest"。
            $digestKey = $hashAlgorithm . '-Digest';
            $digest = $fields[$digestKey] ?? '';
            $encrypted = (($fields['Encrypted'] ?? '') === 'true');
            $originalSize = isset($fields['Original-Size']) ? (int) $fields['Original-Size'] : null;

            $entries[] = new ManifestEntry($name, $size, $digest, $encrypted, $originalSize);
        }

        return new self($manifestVersion, $ucxVersion, $createdBy, $hashAlgorithm, $entries);
    }

    /**
     * 把一个段（多行 "Key: Value"）解析成 key→value map。
     *
     * 注意：按第一个 ": "（冒号+空格）切分，与参考实现一致。
     *
     * @return array<string,string>
     */
    private static function parseSection(string $section): array
    {
        $out = [];
        foreach (explode("\n", $section) as $line) {
            if ($line === '') {
                continue;
            }
            $sep = strpos($line, ': ');
            if ($sep === false) {
                continue; // 不符合 "Key: Value" 的行忽略。
            }
            $key = substr($line, 0, $sep);
            $value = substr($line, $sep + 2);
            $out[$key] = $value;
        }
        return $out;
    }
}
