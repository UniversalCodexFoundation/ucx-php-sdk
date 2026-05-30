<?php

/**
 * Unicodex UCX SDK — 纯 PHP BLAKE3 实现（Pure-PHP BLAKE3）
 *
 * 为什么是纯 PHP？
 *   BLAKE3 是 UCX 阅读器唯一的「硬依赖」（连最小 MVP 都需要它做完整性校验）。
 *   PHP 没有进入核心的 BLAKE3 扩展，常见的 BlakeOne/blake3 是基于 FFI 的绑定，
 *   需要本机存在 BLAKE3 C 动态库，无法保证在所有环境可用。为了让本 SDK
 *   「自包含、可独立开源、零原生扩展即可完成 L1 完整性校验」，这里提供一份
 *   纯 PHP 的 BLAKE3，正确性优先（而非速度）。
 *
 * 实现范围：
 *   仅实现「无 key、无 KDF context」的标准哈希模式，支持任意长度输出（默认 32 字节）——
 *   这正是 UCX 在 MANIFEST 完整性（§5）与签名摘要（§6）中使用的全部场景。
 *   未实现 keyed_hash / derive_key（UCX 不需要）。
 *
 * 设计取舍：
 *   采用「整串一次性、递归 compress_subtree」的清晰结构（对应官方
 *   reference 实现的 hash 递归），而非难以验证的流式状态机。输入会整体载入内存；
 *   对阅读器场景（章节、MANIFEST、ZIP 区段）完全够用。
 *
 * 算法依据：官方 BLAKE3 规范与 reference.rs。轮函数 g、消息置换 MSG_PERMUTATION、
 *   IV、压缩函数、chunk 链接与 parent 合并均严格对应规范。所有 32 位运算都用
 *   & 0xffffffff 显式截断，以适配 PHP 在 64 位平台上的整数语义。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

/**
 * 纯 PHP BLAKE3 哈希器。
 *
 * 典型用法：
 *   $digest = Blake3::hash($bytes);          // 32 字节原始摘要（binary string）
 */
final class Blake3
{
    /** 默认输出摘要长度（字节）。 */
    private const OUT_LEN = 32;

    /** 每个 chunk 的字节数。 */
    private const CHUNK_LEN = 1024;

    /** 压缩函数一次处理的消息块大小（字节）。 */
    private const BLOCK_LEN = 64;

    // ---- 域分隔标志位（domain separation flags）----
    private const CHUNK_START = 1 << 0;
    private const CHUNK_END = 1 << 1;
    private const PARENT = 1 << 2;
    private const ROOT = 1 << 3;

    /**
     * BLAKE3 初始化向量（即 SHA-256 的 IV，8 个 32-bit 字）。
     *
     * @var int[]
     */
    private const IV = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];

    /**
     * 消息字置换表（每轮把 16 个消息字重新排序）。
     *
     * @var int[]
     */
    private const MSG_PERMUTATION = [
        2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
    ];

    /** 工具类，禁止实例化。 */
    private function __construct()
    {
    }

    /**
     * 一次性计算输入字节的 BLAKE3 摘要。
     *
     * @param string $data   任意二进制输入
     * @param int    $outLen 期望输出字节数（默认 32）
     * @return string 原始二进制摘要
     */
    public static function hash(string $data, int $outLen = self::OUT_LEN): string
    {
        // 1) 把输入递归压缩成「根节点的 output」：返回一个 (cv, block, blockLen, flags)
        //    四元组，描述根压缩的输入。空输入按一个空 chunk 处理。
        $root = self::compressSubtreeToParentNode($data, 0, self::IV);

        // 2) 用 output block counter 反复压缩根节点，产生任意长度输出（XOF）。
        [$cv, $blockWords, $blockLen, $flags] = $root;
        $out = '';
        $counter = 0;
        while (strlen($out) < $outLen) {
            $words = self::compress($cv, $blockWords, $counter, $blockLen, $flags | self::ROOT);
            for ($i = 0; $i < 16 && strlen($out) < $outLen; $i++) {
                $out .= pack('V', $words[$i]);
            }
            $counter++;
        }
        return substr($out, 0, $outLen);
    }

    /**
     * 递归地把 [data 从 chunkOffset*CHUNK_LEN 起] 的一段压缩为「根输出参数」。
     *
     * 返回根节点压缩函数的输入四元组 [cv, blockWords(16), blockLen, flags]，
     * 由调用方在最外层补 ROOT 标志并做 XOF。这样可以正确支持单 chunk 与多 chunk，
     * 且把「是否为根」的决定权留给最外层。
     *
     * @param string $data        完整输入
     * @param int    $chunkStart  本子树覆盖的第一个 chunk 的序号
     * @param int[]  $keyWords    链值起点（标准哈希恒为 IV）
     * @return array{0:int[],1:int[],2:int,3:int}
     */
    private static function compressSubtreeToParentNode(string $data, int $chunkStart, array $keyWords): array
    {
        $len = strlen($data);

        // 叶子情形：输入恰好 ≤ 1 个 chunk —— 直接把这一段当作单个 chunk 处理，
        // 返回其「最后一块」的压缩输入（不带 ROOT，由调用方补）。
        if ($len <= self::CHUNK_LEN) {
            return self::chunkRootNode($data, $chunkStart, $keyWords);
        }

        // 否则把输入按「左子树尽可能大的 2 的幂个 chunk」切分。
        // 左子树 chunk 数 = 不超过 (总 chunk 数 - 1) 的最大 2 的幂。
        $totalChunks = intdiv($len + self::CHUNK_LEN - 1, self::CHUNK_LEN);
        $leftChunks = self::largestPowerOfTwoLessThan($totalChunks);
        $leftLen = $leftChunks * self::CHUNK_LEN;

        $leftData = substr($data, 0, $leftLen);
        $rightData = substr($data, $leftLen);

        // 左、右子树各自压缩成一个 CV（注意：子树不是根，要真正压出 CV）。
        $leftCv = self::compressSubtreeToCv($leftData, $chunkStart, $keyWords);
        $rightCv = self::compressSubtreeToCv($rightData, $chunkStart + $leftChunks, $keyWords);

        // 根节点是这两个子 CV 的 parent；返回其压缩输入（PARENT，不带 ROOT）。
        return [$keyWords, array_merge($leftCv, $rightCv), self::BLOCK_LEN, self::PARENT];
    }

    /**
     * 递归地把一段输入压缩为一个 8 字链值 CV（非根，始终真正压缩）。
     *
     * @param int[] $keyWords
     * @return int[] 8 个字
     */
    private static function compressSubtreeToCv(string $data, int $chunkStart, array $keyWords): array
    {
        $len = strlen($data);

        if ($len <= self::CHUNK_LEN) {
            // 单 chunk：完整压缩出它的 CV。
            return self::chunkCv($data, $chunkStart, $keyWords);
        }

        $totalChunks = intdiv($len + self::CHUNK_LEN - 1, self::CHUNK_LEN);
        $leftChunks = self::largestPowerOfTwoLessThan($totalChunks);
        $leftLen = $leftChunks * self::CHUNK_LEN;

        $leftCv = self::compressSubtreeToCv(substr($data, 0, $leftLen), $chunkStart, $keyWords);
        $rightCv = self::compressSubtreeToCv(substr($data, $leftLen), $chunkStart + $leftChunks, $keyWords);

        $out = self::compress($keyWords, array_merge($leftCv, $rightCv), 0, self::BLOCK_LEN, self::PARENT);
        return array_slice($out, 0, 8);
    }

    /**
     * 把一个完整 chunk（≤ 1024 字节）压缩为它的 8 字链值 CV。
     *
     * @param int[] $keyWords
     * @return int[] 8 个字
     */
    private static function chunkCv(string $chunk, int $chunkCounter, array $keyWords): array
    {
        [$cv, $blockWords, $blockLen, $flags] = self::chunkRootNode($chunk, $chunkCounter, $keyWords);
        // chunkRootNode 返回的是「最后一块」的压缩输入；这里真正压一次得到 CV。
        $out = self::compress($cv, $blockWords, $chunkCounter, $blockLen, $flags);
        return array_slice($out, 0, 8);
    }

    /**
     * 处理一个 chunk 的前若干完整块，返回「最后一块」的压缩输入四元组。
     *
     * 即：把 chunk 里除最后一块以外的所有 64 字节块逐个压缩进链值，
     * 然后返回 [当前链值, 最后一块(16字), 最后一块有效长度, 最后一块标志]。
     * 调用方既可补 ROOT 做根输出，也可直接压一次得到该 chunk 的 CV。
     *
     * @param int[] $keyWords
     * @return array{0:int[],1:int[],2:int,3:int}
     */
    private static function chunkRootNode(string $chunk, int $chunkCounter, array $keyWords): array
    {
        $cv = $keyWords;
        $len = strlen($chunk);
        $blockCount = $len === 0 ? 1 : intdiv($len + self::BLOCK_LEN - 1, self::BLOCK_LEN);

        // 压缩前 blockCount-1 个「满块」。
        for ($i = 0; $i < $blockCount - 1; $i++) {
            $block = substr($chunk, $i * self::BLOCK_LEN, self::BLOCK_LEN);
            $flags = ($i === 0) ? self::CHUNK_START : 0;
            $out = self::compress($cv, self::wordsFromLEBytes($block), $chunkCounter, self::BLOCK_LEN, $flags);
            $cv = array_slice($out, 0, 8);
        }

        // 准备最后一块（可能不足 64 字节，补零）。
        $lastIndex = $blockCount - 1;
        $lastBlock = substr($chunk, $lastIndex * self::BLOCK_LEN);
        $lastLen = strlen($lastBlock); // 空 chunk 时为 0
        $padded = $lastBlock . str_repeat("\0", self::BLOCK_LEN - $lastLen);

        $flags = self::CHUNK_END;
        if ($lastIndex === 0) {
            // 整个 chunk 只有一块。
            $flags |= self::CHUNK_START;
        }

        return [$cv, self::wordsFromLEBytes($padded), $lastLen, $flags];
    }

    /**
     * 返回严格小于 $n 的最大 2 的幂（$n ≥ 2）。
     */
    private static function largestPowerOfTwoLessThan(int $n): int
    {
        $p = 1;
        while ($p * 2 < $n) {
            $p *= 2;
        }
        return $p;
    }

    // ------------------------------------------------------------------
    // 压缩函数与轮函数
    // ------------------------------------------------------------------

    /**
     * BLAKE3 压缩函数 F：8 字链值 + 16 字消息块 → 16 字输出。
     *
     * @param int[] $cv       链值（8 字）
     * @param int[] $block    消息块（16 字，小端解码自 64 字节）
     * @param int   $counter  chunk / output 计数器
     * @param int   $blockLen 该块有效字节数
     * @param int   $flags    域分隔标志
     * @return int[] 16 字
     */
    private static function compress(array $cv, array $block, int $counter, int $blockLen, int $flags): array
    {
        $counterLow = $counter & 0xFFFFFFFF;
        $counterHigh = ($counter >> 32) & 0xFFFFFFFF;

        $state = [
            $cv[0], $cv[1], $cv[2], $cv[3],
            $cv[4], $cv[5], $cv[6], $cv[7],
            self::IV[0], self::IV[1], self::IV[2], self::IV[3],
            $counterLow, $counterHigh, $blockLen & 0xFFFFFFFF, $flags & 0xFFFFFFFF,
        ];

        $m = $block;

        for ($round = 0; $round < 7; $round++) {
            // 列混合
            self::g($state, $m, 0, 4, 8, 12, 0, 1);
            self::g($state, $m, 1, 5, 9, 13, 2, 3);
            self::g($state, $m, 2, 6, 10, 14, 4, 5);
            self::g($state, $m, 3, 7, 11, 15, 6, 7);
            // 对角混合
            self::g($state, $m, 0, 5, 10, 15, 8, 9);
            self::g($state, $m, 1, 6, 11, 12, 10, 11);
            self::g($state, $m, 2, 7, 8, 13, 12, 13);
            self::g($state, $m, 3, 4, 9, 14, 14, 15);

            if ($round < 6) {
                $permuted = [];
                for ($i = 0; $i < 16; $i++) {
                    $permuted[$i] = $m[self::MSG_PERMUTATION[$i]];
                }
                $m = $permuted;
            }
        }

        $out = [];
        for ($i = 0; $i < 8; $i++) {
            $out[$i] = ($state[$i] ^ $state[$i + 8]) & 0xFFFFFFFF;
        }
        for ($i = 0; $i < 8; $i++) {
            $out[$i + 8] = ($state[$i + 8] ^ $cv[$i]) & 0xFFFFFFFF;
        }
        return $out;
    }

    /**
     * 混合函数 g（四元组 + 两个消息字），原地修改 $state。
     *
     * @param int[] &$state 16 字内部状态（按引用）
     * @param int[] $m      当前轮的 16 个消息字
     */
    private static function g(array &$state, array $m, int $a, int $b, int $c, int $d, int $mx, int $my): void
    {
        $x = $m[$mx];
        $y = $m[$my];

        $state[$a] = self::add($state[$a], self::add($state[$b], $x));
        $state[$d] = self::rotr($state[$d] ^ $state[$a], 16);
        $state[$c] = self::add($state[$c], $state[$d]);
        $state[$b] = self::rotr($state[$b] ^ $state[$c], 12);
        $state[$a] = self::add($state[$a], self::add($state[$b], $y));
        $state[$d] = self::rotr($state[$d] ^ $state[$a], 8);
        $state[$c] = self::add($state[$c], $state[$d]);
        $state[$b] = self::rotr($state[$b] ^ $state[$c], 7);
    }

    /** 32 位模加。 */
    private static function add(int $a, int $b): int
    {
        return ($a + $b) & 0xFFFFFFFF;
    }

    /** 32 位循环右移。 */
    private static function rotr(int $x, int $n): int
    {
        $x &= 0xFFFFFFFF;
        return (($x >> $n) | ($x << (32 - $n))) & 0xFFFFFFFF;
    }

    /**
     * 把 64 字节块小端解码为 16 个 32-bit 无符号字。
     *
     * @return int[] 16 个字
     */
    private static function wordsFromLEBytes(string $block): array
    {
        /** @var array<int,int> $vals */
        $vals = unpack('V16', $block);
        return array_values($vals);
    }
}
