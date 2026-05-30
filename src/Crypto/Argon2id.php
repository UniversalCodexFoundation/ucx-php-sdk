<?php

/**
 * Unicodex UCX SDK — 纯 PHP Argon2id（RFC 9106）
 *
 * 为什么需要它？
 *   UCX 口令模式默认 Argon2id 参数为 m=65536 KiB, t=3, **p=4**, v=0x13。
 *   PHP 的 ext-sodium（libsodium）的 sodium_crypto_pwhash 把 Argon2id 的
 *   并行度**硬编码为 1**，无法复现 p=4 的密钥；password_hash(PASSWORD_ARGON2ID)
 *   虽支持 threads，但返回编码串且不允许指定 salt，无法当作 KDF 使用。
 *   因此，为了让本 SDK 真正达到 L3（口令解密）且对任意 parallelism 正确，
 *   这里实现一份纯 PHP 的 Argon2id，严格按 RFC 9106。
 *
 * 依赖：
 *   仅依赖 BLAKE2b（通过 ext-sodium 的 sodium_crypto_generichash，可指定输出长度
 *   与 key）。BLAKE2b 是 Argon2 内部 H 与 H' 的底层哈希。若运行环境无 ext-sodium，
 *   本类不可用——此时口令模式（Argon2id）会被诚实地标记为不支持。
 *
 * 正确性优先：内部压缩函数 G 直接按 RFC 9106 §3.5（基于 BLAKE2b 轮函数）实现，
 *   所有 64 位运算用 gmp 风格的 & 掩码在 PHP 64 位整数上完成。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Crypto;

use Unicodex\Ucx\Exception\UnsupportedException;

/** RFC 9106 Argon2id 密钥派生函数（纯 PHP）。 */
final class Argon2id
{
    /** Argon2 类型常量：Argon2id = 2。 */
    private const TYPE_ARGON2ID = 2;

    /** Argon2 版本 0x13（19）。 */
    private const VERSION = 0x13;

    /** SYNC points（每个 pass 分 4 个 slice）。 */
    private const SYNC_POINTS = 4;

    /** 64 位掩码。 */
    private const MASK64 = -1; // 在 64 位 PHP 上 -1 即全 1；配合 intdiv/算术使用需谨慎，见下。

    /** 本类是否可在当前环境运行（需要 ext-sodium 的 BLAKE2b）。 */
    public static function isAvailable(): bool
    {
        return function_exists('sodium_crypto_generichash');
    }

    /**
     * 派生密钥。
     *
     * @param string $password     口令字节（调用方负责 NFC 归一化）
     * @param string $salt         盐
     * @param int    $memoryKib    内存成本（KiB）
     * @param int    $iterations   时间成本（pass 数）
     * @param int    $parallelism  并行度（lane 数）
     * @param int    $outLen       期望输出字节数（32 或 64）
     * @return string 原始派生密钥
     * @throws UnsupportedException 无 BLAKE2b 时
     */
    public static function derive(
        string $password,
        string $salt,
        int $memoryKib,
        int $iterations,
        int $parallelism,
        int $outLen
    ): string {
        if (!self::isAvailable()) {
            throw new UnsupportedException('Argon2id requires ext-sodium (BLAKE2b)');
        }

        $p = $parallelism;
        $m = $memoryKib;
        $t = $iterations;

        // 1) 计算 H0（RFC 9106 §3.2）。
        $h0 = self::computeH0($password, $salt, $p, $outLen, $m, $t);

        // 2) 内存块数 m' = 4*p*floor(m/(4*p))，按 lane/slice 对齐。
        $columns = intdiv($m, self::SYNC_POINTS * $p); // 每 lane 每 slice 的块数 = q/4
        $laneLength = $columns * self::SYNC_POINTS;     // 每 lane 的块数 q
        $memoryBlocks = $laneLength * $p;
        $segmentLength = $columns;                      // 每个 segment 的块数

        // 内存：$memoryBlocks 个 1024 字节块。用 PHP 数组保存每块（binary string）。
        // 为节省内存，块以 string 存储；G 计算时临时转为 64 位字数组。
        $B = array_fill(0, $memoryBlocks, '');

        // 3) 初始化每个 lane 的前两块。
        for ($lane = 0; $lane < $p; $lane++) {
            // B[lane][0] = H'(H0 || LE32(0) || LE32(lane))
            $B[$lane * $laneLength + 0] = self::hashPrime(
                $h0 . self::le32(0) . self::le32($lane),
                1024
            );
            // B[lane][1] = H'(H0 || LE32(1) || LE32(lane))
            $B[$lane * $laneLength + 1] = self::hashPrime(
                $h0 . self::le32(1) . self::le32($lane),
                1024
            );
        }

        // 4) 填充内存（RFC 9106 §3.4）。
        for ($pass = 0; $pass < $t; $pass++) {
            for ($slice = 0; $slice < self::SYNC_POINTS; $slice++) {
                for ($lane = 0; $lane < $p; $lane++) {
                    self::fillSegment(
                        $B,
                        $pass,
                        $lane,
                        $slice,
                        $p,
                        $laneLength,
                        $segmentLength,
                        $t
                    );
                }
            }
        }

        // 5) 最终块 = 各 lane 最后一块异或求和，再 H' 到 outLen。
        $final = $B[0 * $laneLength + ($laneLength - 1)];
        for ($lane = 1; $lane < $p; $lane++) {
            $final = self::xorStr($final, $B[$lane * $laneLength + ($laneLength - 1)]);
        }
        return self::hashPrime($final, $outLen);
    }

    // ------------------------------------------------------------------
    // H0 与 H'
    // ------------------------------------------------------------------

    /**
     * 计算 H0（64 字节）。RFC 9106 §3.2：
     *   H0 = BLAKE2b-512( LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(v)
     *        || LE32(type) || LE32(len(P)) || P || LE32(len(S)) || S
     *        || LE32(len(K)=0) || LE32(len(X)=0) )
     */
    private static function computeH0(
        string $password,
        string $salt,
        int $p,
        int $tagLen,
        int $m,
        int $t
    ): string {
        $input = self::le32($p)
            . self::le32($tagLen)
            . self::le32($m)
            . self::le32($t)
            . self::le32(self::VERSION)
            . self::le32(self::TYPE_ARGON2ID)
            . self::le32(strlen($password)) . $password
            . self::le32(strlen($salt)) . $salt
            . self::le32(0)  // secret key K：空
            . self::le32(0); // associated data X：空
        return sodium_crypto_generichash($input, '', 64);
    }

    /**
     * 变长哈希 H'（RFC 9106 §3.3）。
     *
     * 若 outLen ≤ 64：直接 BLAKE2b(outLen, LE32(outLen) || input)。
     * 否则：分块法生成。
     */
    private static function hashPrime(string $input, int $outLen): string
    {
        $prefixed = self::le32($outLen) . $input;
        if ($outLen <= 64) {
            return sodium_crypto_generichash($prefixed, '', $outLen);
        }

        // r = ceil(outLen/32) - 2
        $out = '';
        $v = sodium_crypto_generichash($prefixed, '', 64);
        $out .= substr($v, 0, 32);
        $remaining = $outLen - 32;
        while ($remaining > 64) {
            $v = sodium_crypto_generichash($v, '', 64);
            $out .= substr($v, 0, 32);
            $remaining -= 32;
        }
        // 最后一块长度 = remaining（≤64）。
        $v = sodium_crypto_generichash($v, '', $remaining);
        $out .= $v;
        return substr($out, 0, $outLen);
    }

    // ------------------------------------------------------------------
    // 段填充与引用块选择
    // ------------------------------------------------------------------

    /**
     * 填充 (pass, lane, slice) 对应的一个 segment（RFC 9106 §3.4）。
     *
     * @param string[] &$B 内存块数组（按引用，原地更新）
     */
    private static function fillSegment(
        array &$B,
        int $pass,
        int $lane,
        int $slice,
        int $lanes,
        int $laneLength,
        int $segmentLength,
        int $totalPasses
    ): void {
        // Argon2id：第一个 pass 的前两个 slice 用「data-independent」寻址（像 Argon2i），
        // 其余用「data-dependent」（像 Argon2d）。
        $dataIndependent = ($pass === 0 && $slice < 2);

        // segment 内起始列索引：pass0/slice0 的前两块已初始化，从第 2 块开始。
        $startingIndex = ($pass === 0 && $slice === 0) ? 2 : 0;

        // data-independent 地址块状态：
        //   addressBlock 在「进入段时」与「每跨 128 个位置时」重新生成；
        //   地址索引按段内位置 $i 取 $i % 128（与官方 phc-winner-argon2 一致）。
        $addressBlock = null;
        $addrCounter = 0;

        $memoryBlocks = $laneLength * $lanes;

        for ($i = $startingIndex; $i < $segmentLength; $i++) {
            // 当前块在内存中的绝对偏移。
            $currentOffset = $lane * $laneLength + $slice * $segmentLength + $i;

            // 前一块：段首块（$i==0）取上一段最后一块；段首在 lane 开头则取 lane 最后一块。
            if ($i === 0) {
                $prevOffset = ($slice > 0)
                    ? ($lane * $laneLength + $slice * $segmentLength - 1)
                    : ($lane * $laneLength + $laneLength - 1);
            } else {
                $prevOffset = $currentOffset - 1;
            }

            // 1) 取 J1,J2（pseudo-random）。
            if ($dataIndependent) {
                // 进入段（$i==$startingIndex）或每跨满 128 个位置时重新生成地址块。
                if (($i % 128 === 0) || ($i === $startingIndex)) {
                    $addrCounter++;
                    $input = self::le64($pass)
                        . self::le64($lane)
                        . self::le64($slice)
                        . self::le64($memoryBlocks)
                        . self::le64($totalPasses)
                        . self::le64(self::TYPE_ARGON2ID)
                        . self::le64($addrCounter)
                        . str_repeat("\0", 1024 - 7 * 8);
                    $zero = str_repeat("\0", 1024);
                    $addressBlock = self::compressG($zero, self::compressG($zero, $input));
                }
                $off = ($i % 128) * 8;
                $j1 = self::u32le($addressBlock, $off);
                $j2 = self::u32le($addressBlock, $off + 4);
            } else {
                // data-dependent：从前一块的前 8 字节取 J1（低32），接 4 字节取 J2。
                $prevBlock = $B[$prevOffset];
                $j1 = self::u32le($prevBlock, 0);
                $j2 = self::u32le($prevBlock, 4);
            }

            // 2) 计算引用 lane（pass0/slice0 只能引用当前 lane）。
            $refLane = ($pass === 0 && $slice === 0) ? $lane : ($j2 % $lanes);
            $refIndex = self::computeRefIndex(
                $j1,
                $refLane === $lane,
                $pass,
                $slice,
                $i,
                $laneLength,
                $segmentLength
            );
            $refOffset = $refLane * $laneLength + $refIndex;

            // 3) 计算新块。
            $newBlock = self::compressG($B[$prevOffset], $B[$refOffset]);

            if ($pass > 0) {
                // 后续 pass：新块与原块异或。
                $newBlock = self::xorStr($newBlock, $B[$currentOffset]);
            }
            $B[$currentOffset] = $newBlock;
        }
    }

    /**
     * 计算引用块的相对/绝对索引（RFC 9106 §3.4.1 的映射）。
     *
     * 返回的是「引用 lane 内的绝对块索引」。
     */
    private static function computeRefIndex(
        int $j1,
        bool $sameLane,
        int $pass,
        int $slice,
        int $index,
        int $laneLength,
        int $segmentLength
    ): int {
        // 计算引用窗口大小 referenceAreaSize。
        if ($pass === 0) {
            if ($slice === 0) {
                // 同 lane，能引用 [0, index-1]。
                $referenceAreaSize = $index - 1;
            } elseif ($sameLane) {
                $referenceAreaSize = $slice * $segmentLength + $index - 1;
            } else {
                $referenceAreaSize = $slice * $segmentLength + ($index === 0 ? -1 : 0);
            }
        } else {
            if ($sameLane) {
                $referenceAreaSize = $laneLength - $segmentLength + $index - 1;
            } else {
                $referenceAreaSize = $laneLength - $segmentLength + ($index === 0 ? -1 : 0);
            }
        }
        if ($referenceAreaSize < 0) {
            $referenceAreaSize = 0;
        }

        // 相对位置映射（RFC 9106 §3.4.1）：
        //   x = (J1^2) >> 32 (在 [0, 2^32) 上)
        //   y = (referenceAreaSize * x) >> 32
        //   z = referenceAreaSize - 1 - y
        // 注意：J1 可达 2^32-1，J1*J1 接近 2^64 会溢出 PHP 整数为 float。
        // 用 mul3232 取高 32 位（即 >> 32），避免溢出。
        $x = self::mul3232($j1, $j1)[1];
        // referenceAreaSize ≤ laneLength（远小于 2^32），x < 2^32，乘积 < 2^48，PHP 64 位安全。
        $y = ($referenceAreaSize * $x) >> 32;
        $relativePosition = $referenceAreaSize - 1 - $y;

        // 计算 startPosition（segment 起点）。
        $startPosition = 0;
        if ($pass !== 0) {
            $startPosition = ($slice === self::SYNC_POINTS - 1)
                ? 0
                : ($slice + 1) * $segmentLength;
        }

        $absolute = ($startPosition + $relativePosition) % $laneLength;
        return $absolute;
    }

    // ------------------------------------------------------------------
    // 压缩函数 G（RFC 9106 §3.5）
    // ------------------------------------------------------------------

    /**
     * Argon2 压缩函数 G(X, Y)：两个 1024 字节块 → 1024 字节块。
     *
     * R = X xor Y；对 R 的每一行（8×16 矩阵的行，128字节=16个64位字）应用 P；
     * 再对每一列应用 P；最后 R xor (列处理结果) ……实际为：Z = P 行 + P 列；
     * 返回 Z xor R。
     */
    private static function compressG(string $x, string $y): string
    {
        $r = self::xorStr($x, $y); // R = X ^ Y，1024 字节

        // 解为 128 个 64 位字。
        $words = array_values(unpack('P128', $r)); // 'P' = u64 LE

        // 对每一行（8 个 16 字的行）应用 P。
        for ($row = 0; $row < 8; $row++) {
            $base = $row * 16;
            $v = array_slice($words, $base, 16);
            $v = self::permutationP($v);
            for ($k = 0; $k < 16; $k++) {
                $words[$base + $k] = $v[$k];
            }
        }

        // 对每一列（8 个 16 字的列）应用 P。列由跨行抽取的字组成：
        // 列 col 的 16 个字索引为：行 0..7 的第 (2*col) 与 (2*col+1) 个字。
        for ($col = 0; $col < 8; $col++) {
            $idx = [];
            for ($row = 0; $row < 8; $row++) {
                $idx[] = $row * 16 + 2 * $col;
                $idx[] = $row * 16 + 2 * $col + 1;
            }
            $v = [];
            foreach ($idx as $j) {
                $v[] = $words[$j];
            }
            $v = self::permutationP($v);
            $kk = 0;
            foreach ($idx as $j) {
                $words[$j] = $v[$kk++];
            }
        }

        // 打包回字节，再与初始 R 异或。
        $z = pack('P128', ...$words);
        return self::xorStr($z, $r);
    }

    /**
     * Argon2 的置换 P（基于 BLAKE2b 轮函数 G_B，作用于 16 个 64 位字）。
     *
     * @param int[] $v 16 个 64 位字（按引用值拷贝）
     * @return int[] 处理后的 16 个字
     */
    private static function permutationP(array $v): array
    {
        // 8 次 GB 调用：4 列 + 4 对角。
        self::gb($v, 0, 4, 8, 12);
        self::gb($v, 1, 5, 9, 13);
        self::gb($v, 2, 6, 10, 14);
        self::gb($v, 3, 7, 11, 15);
        self::gb($v, 0, 5, 10, 15);
        self::gb($v, 1, 6, 11, 12);
        self::gb($v, 2, 7, 8, 13);
        self::gb($v, 3, 4, 9, 14);
        return $v;
    }

    /**
     * BLAKE2b 风格混合函数 GB（Argon2 变体，含 64 位低 32 位乘法项）。
     * RFC 9106 §3.5：
     *   a = a + b + 2 * trunc32(a) * trunc32(b)
     *   d = rotr64(d ^ a, 32)
     *   c = c + d + 2 * trunc32(c) * trunc32(d)
     *   b = rotr64(b ^ c, 24)
     *   a = a + b + 2 * trunc32(a) * trunc32(b)
     *   d = rotr64(d ^ a, 16)
     *   c = c + d + 2 * trunc32(c) * trunc32(d)
     *   b = rotr64(b ^ c, 63)
     *
     * @param int[] &$v
     */
    private static function gb(array &$v, int $a, int $b, int $c, int $d): void
    {
        $v[$a] = self::fBlaMka($v[$a], $v[$b]);
        $v[$d] = self::rotr64($v[$d] ^ $v[$a], 32);
        $v[$c] = self::fBlaMka($v[$c], $v[$d]);
        $v[$b] = self::rotr64($v[$b] ^ $v[$c], 24);
        $v[$a] = self::fBlaMka($v[$a], $v[$b]);
        $v[$d] = self::rotr64($v[$d] ^ $v[$a], 16);
        $v[$c] = self::fBlaMka($v[$c], $v[$d]);
        $v[$b] = self::rotr64($v[$b] ^ $v[$c], 63);
    }

    /**
     * f_BLAMKA(x, y) = x + y + 2 * lower32(x) * lower32(y)，全部 mod 2^64。
     *
     * 关键：lower32(x)*lower32(y) 最大约 2^64，再乘 2 会到 2^65，超过 PHP 有符号
     * 64 位范围。为避免溢出未定义，用 64 位字的「无符号模加/模乘」手工实现。
     */
    private static function fBlaMka(int $x, int $y): int
    {
        $xl = $x & 0xFFFFFFFF;
        $yl = $y & 0xFFFFFFFF;
        // m = 2 * xl * yl mod 2^64，用 64 位安全乘法。
        $m = self::mulMod64($xl, $yl);
        $m = self::add64($m, $m); // *2 即自加
        // x + y + m mod 2^64
        return self::add64(self::add64($x, $y), $m);
    }

    /**
     * 64 位无符号模加 (a + b) mod 2^64。
     *
     * 关键：PHP 整数加法**不会回绕**——溢出 PHP_INT_MAX 会变成 float 丢精度。
     * 因此必须用 32 位半字 + 进位的方式，全程留在整数域并用位运算重组，
     * 这样位模式才正确（位运算不会溢出为 float）。
     */
    private static function add64(int $a, int $b): int
    {
        $al = $a & 0xFFFFFFFF;
        $ah = ($a >> 32) & 0xFFFFFFFF;
        $bl = $b & 0xFFFFFFFF;
        $bh = ($b >> 32) & 0xFFFFFFFF;

        $lo = $al + $bl;                 // < 2^33，安全
        $carry = ($lo >> 32) & 0x1;
        $lo &= 0xFFFFFFFF;
        $hi = ($ah + $bh + $carry) & 0xFFFFFFFF;
        return ($hi << 32) | $lo;
    }

    /**
     * 64 位无符号模乘 a*b mod 2^64，避免中间溢出。
     * 用 32 位拆分：a=ah*2^32+al，b=bh*2^32+bl。
     *   a*b mod 2^64 = (al*bl) + ((al*bh + ah*bl) << 32) mod 2^64
     * 其中 al*bl 可能达 2^64，需分高低处理。
     */
    private static function mulMod64(int $a, int $b): int
    {
        $al = $a & 0xFFFFFFFF;
        $ah = ($a >> 32) & 0xFFFFFFFF;
        $bl = $b & 0xFFFFFFFF;
        $bh = ($b >> 32) & 0xFFFFFFFF;

        // low = al*bl 的 [lo32, hi32]。
        $low = self::mul3232($al, $bl);

        // cross = al*bh + ah*bl（只取低 32 位，因为它整体左移 32 后只影响高半）。
        // 注意：al*bh、ah*bl 各自 < 2^64，直接相乘会溢出为 float，故只取低 32 位即可，
        // 用 mul3232 拿到 [lo32, hi32] 后只用 lo32。
        $c1 = self::mul3232($al, $bh); // [lo,hi]
        $c2 = self::mul3232($ah, $bl);
        $cross = ($c1[0] + $c2[0]) & 0xFFFFFFFF;

        // 结果高 32 位 = (low.hi32 + cross) mod 2^32；低 32 位 = low.lo32。
        $hi = ($low[1] + $cross) & 0xFFFFFFFF;
        return ($hi << 32) | $low[0];
    }

    /**
     * 两个 32 位无符号数相乘，返回 [低32, 高32]，避免 64 位有符号溢出。
     *
     * @return array{0:int,1:int}
     */
    private static function mul3232(int $a, int $b): array
    {
        // 进一步拆 16 位以保证每个中间积 < 2^48 < 2^63。
        $a0 = $a & 0xFFFF;
        $a1 = ($a >> 16) & 0xFFFF;
        $b0 = $b & 0xFFFF;
        $b1 = ($b >> 16) & 0xFFFF;

        $p00 = $a0 * $b0;          // < 2^32
        $p01 = $a0 * $b1;          // < 2^32
        $p10 = $a1 * $b0;          // < 2^32
        $p11 = $a1 * $b1;          // < 2^32

        // 组合：result = p00 + (p01+p10)<<16 + p11<<32
        $mid = $p01 + $p10;        // < 2^33
        $lo = $p00 + (($mid & 0xFFFF) << 16); // 可能 < 2^33
        $carry = ($lo >> 32) & 0xFFFFFFFF;
        $lo &= 0xFFFFFFFF;
        $hi = $p11 + (($mid >> 16) & 0xFFFFFFFF) + $carry;
        $hi &= 0xFFFFFFFF;
        return [$lo, $hi];
    }

    /** 64 位循环右移。 */
    private static function rotr64(int $x, int $n): int
    {
        if ($n === 0) {
            return $x;
        }
        // 逻辑右移：用无符号移位（PHP >> 是算术右移，对负数补符号位），
        // 故先用掩码清掉高位再移。
        $right = self::ushr64($x, $n);
        $left = $x << (64 - $n); // 左移在 64 位上自然 wrap
        return $right | $left;
    }

    /** 64 位逻辑右移（无符号）。 */
    private static function ushr64(int $x, int $n): int
    {
        if ($n === 0) {
            return $x;
        }
        // 把最高位单独处理：先右移 1 再清掉补进来的符号位，再右移剩余。
        return (($x >> 1) & 0x7FFFFFFFFFFFFFFF) >> ($n - 1);
    }

    // ------------------------------------------------------------------
    // 小工具
    // ------------------------------------------------------------------

    /** 32 位小端编码。 */
    private static function le32(int $n): string
    {
        return pack('V', $n & 0xFFFFFFFF);
    }

    /** 64 位小端编码。 */
    private static function le64(int $n): string
    {
        return pack('P', $n);
    }

    /** 从字节串偏移处读 u32 LE。 */
    private static function u32le(string $s, int $off): int
    {
        /** @var array{1:int} $v */
        $v = unpack('V', substr($s, $off, 4));
        return $v[1];
    }

    /** 等长字节串按位异或。 */
    private static function xorStr(string $a, string $b): string
    {
        return $a ^ $b;
    }
}
