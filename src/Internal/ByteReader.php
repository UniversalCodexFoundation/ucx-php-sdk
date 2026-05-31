<?php

/**
 * Unicodex UCX SDK — 小端二进制读取助手（Little-endian byte reader）
 *
 * UCXE 头部与 Layer 2 签名块的所有整数都是小端（LE）。PHP 的 unpack 提供
 * 'v'(u16 LE) / 'V'(u32 LE) / 'P'(u64 LE，64 位平台) 等格式码，本类对其做带
 * 边界检查的薄封装，越界即抛 InvalidFormatException，避免越界读取静默产生 0。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

use Unicodex\Ucx\Exception\InvalidFormatException;

/** 游标式只读二进制读取器，所有多字节整数按小端解释。 */
final class ByteReader
{
    /** @var string 被读取的字节缓冲。 */
    private string $buf;

    /** @var int 缓冲总长度（缓存，避免反复 strlen）。 */
    private int $len;

    /** @var int 当前读游标偏移。 */
    private int $pos = 0;

    /**
     * [P2 stability] 32 位平台运行时检查。
     *
     * UCX/UCXE 格式大量使用 u64 字段（密文长度、ZIP 偏移等），在 32 位 PHP
     * 上会被 unpack('P') 截断为 32 位有符号整数，静默产生错误结果。
     * 不是在每个 u64 读取点做边界判断（容易遗漏），而是在第一次构造
     * ByteReader 时即拒绝 32 位平台。
     */
    public function __construct(string $buf)
    {
        if (PHP_INT_SIZE < 8) {
            throw new InvalidFormatException(
                'UCX SDK requires a 64-bit PHP build (PHP_INT_SIZE >= 8); '
                . '32-bit platforms silently truncate u64 fields'
            );
        }
        $this->buf = $buf;
        $this->len = strlen($buf);
    }

    /** 当前游标位置。 */
    public function position(): int
    {
        return $this->pos;
    }

    /** 剩余可读字节数。 */
    public function remaining(): int
    {
        return $this->len - $this->pos;
    }

    /** 把游标设置到绝对偏移。 */
    public function seek(int $offset): void
    {
        if ($offset < 0 || $offset > $this->len) {
            throw new InvalidFormatException('seek out of range');
        }
        $this->pos = $offset;
    }

    /** 读 $n 个原始字节并前移游标。 */
    public function bytes(int $n): string
    {
        if ($n < 0 || $this->pos + $n > $this->len) {
            throw new InvalidFormatException('unexpected end of data');
        }
        $out = substr($this->buf, $this->pos, $n);
        $this->pos += $n;
        return $out;
    }

    /** 读 1 个无符号字节。 */
    public function u8(): int
    {
        return ord($this->bytes(1));
    }

    /** 读 1 个无符号 16 位小端整数。 */
    public function u16le(): int
    {
        /** @var array{1:int} $v */
        $v = unpack('v', $this->bytes(2));
        return $v[1];
    }

    /** 读 1 个无符号 32 位小端整数。 */
    public function u32le(): int
    {
        /** @var array{1:int} $v */
        $v = unpack('V', $this->bytes(4));
        return $v[1];
    }

    /**
     * 读 1 个无符号 64 位小端整数。
     *
     * PHP 在 64 位平台用 'P' 解析为有符号 int；UCX 实际数值（长度等）远小于
     * 2^63，因此安全。若解析结果为负（理论上 ≥ 2^63 才会发生），视为越界拒绝。
     */
    public function u64le(): int
    {
        /** @var array{1:int} $v */
        $v = unpack('P', $this->bytes(8));
        $n = $v[1];
        if ($n < 0) {
            throw new InvalidFormatException('64-bit value exceeds platform integer range');
        }
        return $n;
    }

    // ---- 不前移游标的「窥视」读取（供绝对偏移定位用）----

    /** 在绝对偏移 $at 处读 $n 字节，不影响游标。 */
    public function bytesAt(int $at, int $n): string
    {
        if ($at < 0 || $n < 0 || $at + $n > $this->len) {
            throw new InvalidFormatException('read out of range');
        }
        return substr($this->buf, $at, $n);
    }

    /** 在绝对偏移 $at 处读 u32 LE，不影响游标。 */
    public function u32leAt(int $at): int
    {
        /** @var array{1:int} $v */
        $v = unpack('V', $this->bytesAt($at, 4));
        return $v[1];
    }

    /** 在绝对偏移 $at 处读 u64 LE，不影响游标。 */
    public function u64leAt(int $at): int
    {
        /** @var array{1:int} $v */
        $v = unpack('P', $this->bytesAt($at, 8));
        $n = $v[1];
        if ($n < 0) {
            throw new InvalidFormatException('64-bit value exceeds platform integer range');
        }
        return $n;
    }
}
