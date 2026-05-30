<?php

/**
 * Unicodex UCX SDK — 自包含纯 PHP ZIP 读取器（Minimal ZIP reader）
 *
 * 为什么不用 ext-zip / ZipArchive？
 *   1. ZipArchive 只能从磁盘路径打开，openBytes() 需要内存输入；
 *   2. Layer 2 签名校验需要「磁盘上的原始 ZIP 字节」与精确的 EOCD/CD 偏移，
 *      ZipArchive 不暴露这些底层结构；
 *   3. 为保证 SDK 自包含、可独立开源，这里实现一个最小但正确的 ZIP 读取器，
 *      仅覆盖 UCX 用到的特性：STORED 与 DEFLATE 压缩、UTF-8 文件名、
 *      标准（非 ZIP64）EOCD/CD。
 *
 * 本读取器从 Central Directory（CD）枚举条目，按 CD 中出现的顺序保留（等于
 * builder 的写入顺序），并能按需读取条目的「解压后字节」。同时保留整段原始
 * 字节供 Layer 2 使用。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

use Unicodex\Ucx\Constants;
use Unicodex\Ucx\Exception\InvalidFormatException;
use Unicodex\Ucx\Exception\NotFoundException;
use Unicodex\Ucx\Exception\ParseException;

/** 最小 ZIP 读取器。 */
final class ZipReader
{
    // ZIP 结构魔数。
    private const SIG_LOCAL = "\x50\x4B\x03\x04";   // PK\x03\x04 Local File Header
    private const SIG_CD = "\x50\x4B\x01\x02";       // PK\x01\x02 Central Directory entry
    private const SIG_EOCD = "\x50\x4B\x05\x06";     // PK\x05\x06 End Of Central Directory

    /** @var string 整个归档的原始字节。 */
    private string $data;

    /** @var int 数据长度。 */
    private int $size;

    /** @var ZipEntry[] 按 CD 顺序排列的条目列表。 */
    private array $entries = [];

    /** @var array<string,int> 条目名 → 在 $entries 中的索引，便于查找。 */
    private array $byName = [];

    /** @var int EOCD 中记录的 Central Directory 起始偏移（u32）。 */
    private int $cdOffset;

    /** @var int EOCD 记录在文件中的绝对偏移。 */
    private int $eocdOffset;

    /**
     * @param string $data 整个 .ucx 文件的原始字节
     * @throws InvalidFormatException 若不是合法 ZIP / 魔数不在 offset 0
     */
    public function __construct(string $data)
    {
        $this->data = $data;
        $this->size = strlen($data);

        // §1：要求 ZIP 本地文件头魔数 PK\x03\x04 恰好在 offset 0，
        // 拒绝「前置 payload + 末尾 EOCD」式伪装。
        if ($this->size < 4 || substr($data, 0, 4) !== self::SIG_LOCAL) {
            throw new InvalidFormatException('not a ZIP archive (missing PK\\x03\\x04 at offset 0)');
        }

        $this->parseEocd();
        $this->parseCentralDirectory();
    }

    /**
     * 扫描定位 EOCD（从文件尾向前找 PK\x05\x06），读取 CD 偏移。
     */
    private function parseEocd(): void
    {
        // EOCD 至少 22 字节；comment 长度最大 65535，故最多回扫 22+65535。
        $minEocd = 22;
        if ($this->size < $minEocd) {
            throw new InvalidFormatException('file too small to contain EOCD');
        }
        $maxScan = min($this->size, $minEocd + 0xFFFF);
        $found = -1;
        // 从最靠后可能的位置开始往前找签名。
        for ($i = $this->size - $minEocd; $i >= $this->size - $maxScan; $i--) {
            if (substr($this->data, $i, 4) === self::SIG_EOCD) {
                // 校验 comment 长度字段与文件尾一致，避免误命中。
                $commentLen = unpack('v', substr($this->data, $i + 20, 2))[1];
                if ($i + 22 + $commentLen === $this->size) {
                    $found = $i;
                    break;
                }
            }
            if ($i === 0) {
                break;
            }
        }
        if ($found < 0) {
            throw new InvalidFormatException('EOCD record not found');
        }
        $this->eocdOffset = $found;
        // EOCD+16 处是 4 字节的 CD 偏移（u32 LE）。
        $this->cdOffset = unpack('V', substr($this->data, $found + 16, 4))[1];
        if ($this->cdOffset > $this->size) {
            throw new InvalidFormatException('central directory offset out of range');
        }
    }

    /**
     * 遍历 Central Directory，构建条目列表。
     */
    private function parseCentralDirectory(): void
    {
        $p = $this->cdOffset;
        while ($p + 4 <= $this->size && substr($this->data, $p, 4) === self::SIG_CD) {
            // CD 固定头 46 字节。
            if ($p + 46 > $this->size) {
                throw new InvalidFormatException('truncated central directory header');
            }
            $method = unpack('v', substr($this->data, $p + 10, 2))[1];
            $compSize = unpack('V', substr($this->data, $p + 20, 4))[1];
            $uncompSize = unpack('V', substr($this->data, $p + 24, 4))[1];
            $nameLen = unpack('v', substr($this->data, $p + 28, 2))[1];
            $extraLen = unpack('v', substr($this->data, $p + 30, 2))[1];
            $commentLen = unpack('v', substr($this->data, $p + 32, 2))[1];
            $localOffset = unpack('V', substr($this->data, $p + 42, 4))[1];

            $name = substr($this->data, $p + 46, $nameLen);

            $entry = new ZipEntry($name, $method, $compSize, $uncompSize, $localOffset);
            $this->byName[$name] = count($this->entries);
            $this->entries[] = $entry;

            $p += 46 + $nameLen + $extraLen + $commentLen;
        }

        if (count($this->entries) === 0) {
            throw new InvalidFormatException('archive contains no entries');
        }
    }

    /**
     * 返回按归档顺序排列的所有条目名。
     *
     * @return string[]
     */
    public function names(): array
    {
        return array_map(static fn (ZipEntry $e): string => $e->name, $this->entries);
    }

    /** 第 $index 个条目（按归档顺序，0 起）。 */
    public function entryAt(int $index): ?ZipEntry
    {
        return $this->entries[$index] ?? null;
    }

    /** 是否存在名为 $name 的条目。 */
    public function has(string $name): bool
    {
        return isset($this->byName[$name]);
    }

    /**
     * 读取条目 $name 的「解压后字节」。
     *
     * @throws NotFoundException 条目不存在
     * @throws InvalidFormatException Local Header 损坏
     * @throws ParseException DEFLATE 解压失败
     */
    public function read(string $name): string
    {
        if (!isset($this->byName[$name])) {
            throw new NotFoundException("entry not found: {$name}");
        }
        return $this->readEntry($this->entries[$this->byName[$name]]);
    }

    /** 读取指定条目对象的解压后字节。 */
    public function readEntry(ZipEntry $entry): string
    {
        $off = $entry->localHeaderOffset;
        if ($off + 30 > $this->size || substr($this->data, $off, 4) !== self::SIG_LOCAL) {
            throw new InvalidFormatException('invalid local file header');
        }
        // Local Header 的 name/extra 长度可能与 CD 不同（extra 常不同），需各自读取。
        $nameLen = unpack('v', substr($this->data, $off + 26, 2))[1];
        $extraLen = unpack('v', substr($this->data, $off + 28, 2))[1];
        $dataStart = $off + 30 + $nameLen + $extraLen;

        $raw = substr($this->data, $dataStart, $entry->compressedSize);

        if ($entry->method === 0) {
            // STORED：原样返回。
            return $raw;
        }
        if ($entry->method === 8) {
            // DEFLATE：raw deflate（无 zlib 头），用 gzinflate。
            $out = @gzinflate($raw);
            if ($out === false) {
                throw new ParseException("failed to inflate entry: {$entry->name}");
            }
            return $out;
        }
        throw new InvalidFormatException("unsupported compression method {$entry->method} for {$entry->name}");
    }

    // ------------------------------------------------------------------
    // Layer 2 需要的底层访问
    // ------------------------------------------------------------------

    /** 整个归档的原始字节。 */
    public function rawData(): string
    {
        return $this->data;
    }

    /** EOCD 中记录的 Central Directory 起始偏移。 */
    public function centralDirectoryOffset(): int
    {
        return $this->cdOffset;
    }

    /** EOCD 记录本身的绝对偏移。 */
    public function eocdOffset(): int
    {
        return $this->eocdOffset;
    }

    /**
     * 校验「ZIP 条目 index 0 必须是 mimetype，且内容（去尾空白）等于常量」。
     * 对应 UCX-FORMAT §2.1（ucx-parse/src/lib.rs:632-664）。
     *
     * @throws InvalidFormatException 不满足时
     */
    public function assertMimetype(): void
    {
        $first = $this->entryAt(0);
        if ($first === null || $first->name !== Constants::PATH_MIMETYPE) {
            throw new InvalidFormatException('first ZIP entry must be "mimetype"');
        }
        $content = $this->readEntry($first);
        // 比较时容忍尾随空白/换行（builder 写入时无尾随换行，但读取宽容）。
        if (rtrim($content) !== Constants::MIMETYPE) {
            throw new InvalidFormatException('mimetype content mismatch');
        }
    }
}
