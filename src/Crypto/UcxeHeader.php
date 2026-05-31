<?php

/**
 * Unicodex UCX SDK — UCXE 二进制头解析（UCX-FORMAT §7.2）
 *
 * 字段序（整数全 LE）：
 *   magic(4) | ver(1) | algo(1) | kdf(1) | flags(1)
 *   | KDF参数(0/4/12) | saltLen(u16) | salt | ivLen(u16) | iv
 *   | ctLen(u64) | ciphertext | tag
 *
 * 解析时做严格边界检查（salt≤1024、iv≤256、ct≤16GiB、ct+tag≤剩余），
 * 并校验 KDF 参数落在允许范围内（§8）。任何格式问题在「公开解密入口」处
 * 会被折叠成不透明 DecryptionError；本类只负责忠实解析与抛 InvalidFormatException。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Crypto;

use Unicodex\Ucx\Constants;
use Unicodex\Ucx\Exception\InvalidFormatException;
use Unicodex\Ucx\Internal\ByteReader;

/** 解析后的 UCXE 容器（头部字段 + 原始片段）。 */
final class UcxeHeader
{
    // 解析边界（对齐 ucx-crypto/src/format.rs:39-48）。
    private const MAX_SALT = 1024;
    private const MAX_IV = 256;
    private const MAX_CT = 17179869184; // 16 GiB

    /**
     * @param int    $algo        算法 ID（Constants::ALGO_*）
     * @param int    $kdf         KDF ID（Constants::KDF_*）
     * @param int    $flags       原始 flags 字节（含 reserved bits；用于 AAD）
     * @param array<string,int>|null $kdfParams 解析后的 KDF 参数（mem/time/par 或 iters）
     * @param string $kdfParamsBytes 原始 KDF 参数字节（0/4/12），用于 AEAD AAD
     * @param string $headerBytes 前 8 字节原始头（magic|ver|algo|kdf|flags），用于 AAD
     * @param string $salt        salt 原始字节
     * @param string $iv          iv/nonce 原始字节
     * @param string $ciphertext  密文（chunked 模式下是 chunk 流）
     * @param string $tag         认证标签（长度由算法决定）
     * @param bool   $chunked     flags bit0 是否置位
     */
    public function __construct(
        public readonly int $algo,
        public readonly int $kdf,
        public readonly int $flags,
        public readonly ?array $kdfParams,
        public readonly string $kdfParamsBytes,
        public readonly string $headerBytes,
        public readonly string $salt,
        public readonly string $iv,
        public readonly string $ciphertext,
        public readonly string $tag,
        public readonly bool $chunked,
    ) {
    }

    /** 算法对应的认证标签长度。 */
    public static function tagLenForAlgo(int $algo): int
    {
        return match ($algo) {
            Constants::ALGO_AES_256_GCM => Constants::GCM_TAG_LEN,
            Constants::ALGO_AES_256_CBC => Constants::CBC_MAC_LEN,
            Constants::ALGO_CHACHA20_POLY1305 => Constants::CHACHA_TAG_LEN,
            default => throw new InvalidFormatException('unknown UCXE algorithm id'),
        };
    }

    /**
     * 解析一段 UCXE 字节。
     *
     * @throws InvalidFormatException 任何头部/边界/参数问题
     */
    public static function parse(string $data): self
    {
        $r = new ByteReader($data);

        // #1 magic
        $magic = $r->bytes(4);
        if ($magic !== pack('C*', ...Constants::UCXE_MAGIC)) {
            throw new InvalidFormatException('not a UCXE container (bad magic)');
        }
        // #2 format version
        $ver = $r->u8();
        if ($ver !== Constants::UCXE_FORMAT_VERSION) {
            throw new InvalidFormatException('unsupported UCXE format version');
        }
        // #3 algorithm id
        $algo = $r->u8();
        if (!in_array($algo, [
            Constants::ALGO_AES_256_GCM,
            Constants::ALGO_AES_256_CBC,
            Constants::ALGO_CHACHA20_POLY1305,
        ], true)) {
            throw new InvalidFormatException('unknown UCXE algorithm id');
        }
        // #4 kdf id
        $kdf = $r->u8();
        if (!in_array($kdf, [
            Constants::KDF_NONE,
            Constants::KDF_ARGON2ID,
            Constants::KDF_PBKDF2_HMAC_SHA256,
        ], true)) {
            throw new InvalidFormatException('unknown UCXE kdf id');
        }
        // #5 flags（原始字节，含 reserved bits）
        $flags = $r->u8();
        $chunked = ($flags & 0x01) !== 0;

        // 前 8 字节即原始头（用于 AAD）。
        $headerBytes = substr($data, 0, 8);

        // #6 KDF 参数块（0 / 4 / 12 字节，LE）
        $kdfParams = null;
        $kdfParamsBytes = '';
        if ($kdf === Constants::KDF_ARGON2ID) {
            $kdfParamsBytes = $r->bytes(12);
            $pr = new ByteReader($kdfParamsBytes);
            $mem = $pr->u32le();
            $time = $pr->u32le();
            $par = $pr->u32le();
            // §8.1 边界校验
            // parallelism 上限 255：Argon2 参考 C 实现使用 uint8 存储并行度，
            // 超出会导致输出错误（audit v2 ARGON2-BOUND）。
            if ($mem < Constants::ARGON2_MIN_MEM_KIB || $mem > Constants::ARGON2_MAX_MEM_KIB
                || $time < Constants::ARGON2_MIN_TIME || $time > Constants::ARGON2_MAX_TIME
                || $par < Constants::ARGON2_MIN_PARALLELISM
                || $par > Constants::ARGON2_MAX_PARALLELISM) {
                throw new InvalidFormatException('argon2 parameters out of range');
            }
            $kdfParams = ['mem_kib' => $mem, 'time' => $time, 'parallelism' => $par];
        } elseif ($kdf === Constants::KDF_PBKDF2_HMAC_SHA256) {
            $kdfParamsBytes = $r->bytes(4);
            $pr = new ByteReader($kdfParamsBytes);
            $iters = $pr->u32le();
            // §8.2 边界校验
            if ($iters < Constants::PBKDF2_MIN_ITERS || $iters > Constants::PBKDF2_MAX_ITERS) {
                throw new InvalidFormatException('pbkdf2 iterations out of range');
            }
            $kdfParams = ['iterations' => $iters];
        }

        // #7/#8 salt
        $saltLen = $r->u16le();
        if ($saltLen > self::MAX_SALT) {
            throw new InvalidFormatException('salt too large');
        }
        $salt = $r->bytes($saltLen);

        // #9/#10 iv
        $ivLen = $r->u16le();
        if ($ivLen > self::MAX_IV) {
            throw new InvalidFormatException('iv too large');
        }
        $iv = $r->bytes($ivLen);

        // #11/#12 ciphertext
        $ctLen = $r->u64le();
        if ($ctLen > self::MAX_CT) {
            throw new InvalidFormatException('ciphertext too large');
        }
        $tagLen = self::tagLenForAlgo($algo);
        // ct + tag 必须 ≤ 剩余字节。
        if ($ctLen + $tagLen > $r->remaining()) {
            throw new InvalidFormatException('ciphertext/tag exceeds available data');
        }
        $ciphertext = $r->bytes($ctLen);

        // #13 tag（无长度前缀，长度由算法决定）
        $tag = $r->bytes($tagLen);

        return new self(
            $algo,
            $kdf,
            $flags,
            $kdfParams,
            $kdfParamsBytes,
            $headerBytes,
            $salt,
            $iv,
            $ciphertext,
            $tag,
            $chunked,
        );
    }

    /**
     * 构造 AEAD（GCM / ChaCha20）的 AAD：header(8) ‖ kdf_params ‖ salt。
     * 使用磁盘上的原始 flags 字节（含 reserved bits）。UCX-FORMAT §7.6。
     */
    public function aeadAad(): string
    {
        return $this->headerBytes . $this->kdfParamsBytes . $this->salt;
    }

    /**
     * 构造 AES-CBC 的 HMAC AAD：仅 header(8)。UCX-FORMAT §7.6。
     */
    public function cbcAad(): string
    {
        return $this->headerBytes;
    }
}
