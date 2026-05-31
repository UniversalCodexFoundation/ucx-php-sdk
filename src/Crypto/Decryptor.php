<?php

/**
 * Unicodex UCX SDK — UCXE 解密入口（UCX-FORMAT §7）
 *
 * 提供模块级解密能力：直接密钥（KDF=None）与口令模式（KDF≠None）。
 * 支持非分块与分块（>64 MiB 明文）AEAD；CBC 永不分块且在直接密钥模式被拒。
 *
 * 安全：所有解密/解析失败统一折叠为不透明 DecryptionException（防 oracle）。
 *   仅「能力缺失」（缺扩展/库）抛 UnsupportedException，以便诚实声明。
 *   I/O 错误不在此层（由上层处理）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Crypto;

use Unicodex\Ucx\Constants;
use Unicodex\Ucx\Exception\DecryptionException;
use Unicodex\Ucx\Exception\InvalidFormatException;
use Unicodex\Ucx\Exception\UnsupportedException;
use Unicodex\Ucx\Internal\ByteReader;

/** UCXE 解密器（无状态，全部静态）。 */
final class Decryptor
{
    /**
     * 直接密钥解密（KDF=None）。
     *
     * [P1 security] 解密完成后对密钥副本做 best-effort 清零（sodium_memzero），
     * 减少密钥在内存中的驻留时间。
     *
     * @param string $ucxe UCXE 字节
     * @param string $key  32 字节密钥
     * @throws DecryptionException 任何失败
     * @throws UnsupportedException 算法所需扩展缺失
     */
    public static function decryptWithKey(string $ucxe, string $key): string
    {
        if (strlen($key) !== 32) {
            throw new DecryptionException();
        }
        try {
            $h = UcxeHeader::parse($ucxe);
        } catch (InvalidFormatException) {
            throw new DecryptionException();
        }

        // 直接密钥模式要求 KDF=None（§7.8）。
        if ($h->kdf !== Constants::KDF_NONE) {
            throw new DecryptionException();
        }
        // AES-CBC 在直接密钥模式被拒（需要 64 字节 = enc+mac）。
        if ($h->algo === Constants::ALGO_AES_256_CBC) {
            throw new DecryptionException();
        }

        try {
            return self::runDecrypt($h, $key, $key /*未用*/);
        } finally {
            // [P1] Best-effort 清零密钥。
            self::zeroString($key);
        }
    }

    /**
     * 口令模式解密（KDF≠None）。
     *
     * [P1 security] 解密完成后对派生密钥和归一化口令做 best-effort 清零
     * （sodium_memzero），减少敏感材料在内存中的驻留时间。
     *
     * @param string $ucxe       UCXE 字节
     * @param string $passphrase 口令（内部做 NFC 归一化）
     * @throws DecryptionException 任何解密失败
     * @throws UnsupportedException 算法/KDF 所需扩展缺失
     */
    public static function decryptWithPassphrase(string $ucxe, string $passphrase): string
    {
        $normalized = '';
        $derived = '';

        try {
            try {
                $h = UcxeHeader::parse($ucxe);
            } catch (InvalidFormatException) {
                throw new DecryptionException();
            }

            if ($h->kdf === Constants::KDF_NONE) {
                // 口令模式要求有 KDF。
                throw new DecryptionException();
            }

            // NFC 归一化（缺 intl 且非 ASCII 会抛 Unsupported，向上透传）。
            $normalized = Kdf::normalizeNfc($passphrase);

            // CBC 需要 64 字节（enc+mac），AEAD 需要 32 字节。
            $outLen = ($h->algo === Constants::ALGO_AES_256_CBC) ? 64 : 32;

            try {
                $derived = Kdf::derive($h->kdf, $h->kdfParams, $normalized, $h->salt, $outLen);
            } catch (UnsupportedException $e) {
                // 能力缺失：诚实上抛。
                throw $e;
            } catch (\Throwable) {
                throw new DecryptionException();
            }

            if ($h->algo === Constants::ALGO_AES_256_CBC) {
                $encKey = substr($derived, 0, 32);
                $macKey = substr($derived, 32, 32);
                $result = self::runCbc($h, $encKey, $macKey);
                // [P1] 清零 CBC 分拆密钥。
                self::zeroString($encKey);
                self::zeroString($macKey);
                return $result;
            }
            return self::runDecrypt($h, $derived, $derived);
        } finally {
            // [P1] Best-effort 清零派生密钥和归一化口令。
            self::zeroString($derived);
            self::zeroString($normalized);
        }
    }

    /**
     * 执行 AEAD（GCM/ChaCha20）解密，自动分派分块/非分块。
     *
     * @param string $key 32 字节 AEAD 密钥
     */
    private static function runDecrypt(UcxeHeader $h, string $key, string $unusedMac): string
    {
        if ($h->algo === Constants::ALGO_AES_256_CBC) {
            // 直接密钥模式不该走到这里；防御性处理。
            throw new DecryptionException();
        }

        $aad = $h->aeadAad();

        try {
            if ($h->chunked) {
                return self::decryptChunked($h, $key, $aad);
            }
            return self::decryptAeadSingle($h, $key, $aad);
        } catch (UnsupportedException $e) {
            throw $e; // 能力缺失诚实上抛
        } catch (\Throwable) {
            throw new DecryptionException();
        }
    }

    /** 非分块 AEAD 解密。 */
    private static function decryptAeadSingle(UcxeHeader $h, string $key, string $aad): string
    {
        // 非分块 AEAD：nonce 必须 12 字节，tag 必须 16 字节。
        if (strlen($h->iv) !== Constants::AEAD_NONCE_LEN || strlen($h->tag) !== Constants::GCM_TAG_LEN) {
            throw new DecryptionException();
        }
        $pt = self::aeadDecrypt($h->algo, $key, $h->iv, $h->ciphertext, $h->tag, $aad);
        if ($pt === false) {
            throw new DecryptionException();
        }
        return $pt;
    }

    /**
     * 分块 AEAD 解密（§7.7）。
     *
     * 头部 IV 存 12 字节 base nonce；密文字段是 chunk 流：
     *   [chunk_count:u32 LE] then per chunk: [ct_size:u32 LE][ct][tag:16]。
     * 每块 nonce = base[0..8] ‖ u32_be(index)。
     *
     * [P0 anti-truncation] chunk_aad = file_aad || u32_le(chunk_count)，
     * 将总块数绑入每块的 AEAD AAD，防止截断攻击（攻击者删除尾部分块并
     * 篡改 chunk_count 字段）。参考 Rust ucx-crypto/src/chunked.rs:135-140
     * 的 build_chunk_aad。
     */
    private static function decryptChunked(UcxeHeader $h, string $key, string $aad): string
    {
        if (strlen($h->iv) !== Constants::AEAD_NONCE_LEN) {
            throw new DecryptionException();
        }
        $base = $h->iv;
        $r = new ByteReader($h->ciphertext);
        $count = $r->u32le();

        // [P1 security] chunk_count 合理性检查：每块至少含 16 字节（tag），
        // 且硬上限 16777216（2^24），防止恶意 chunk_count 导致 CPU DoS
        // （audit v2 CHUNK-COUNT-BOUND）。
        $maxChunks = min(16777216, intdiv($r->remaining(), Constants::GCM_TAG_LEN));
        if ($count === 0 || $count > $maxChunks) {
            throw new DecryptionException();
        }

        // [P0] 构造 chunk_aad = file_aad || u32_le(chunk_count)。
        // 将 chunk_count 的 4 字节小端表示追加到文件级 AAD，使每块的 AEAD
        // 认证覆盖「文件本应含多少块」，封堵静默截断攻击。
        $chunkAad = $aad . pack('V', $count);

        $out = '';
        for ($i = 0; $i < $count; $i++) {
            $ctSize = $r->u32le();
            $ct = $r->bytes($ctSize);
            $tag = $r->bytes(Constants::GCM_TAG_LEN);
            // nonce = base[0..8] ‖ u32_be(i)
            $nonce = substr($base, 0, 8) . pack('N', $i);
            $pt = self::aeadDecrypt($h->algo, $key, $nonce, $ct, $tag, $chunkAad);
            if ($pt === false) {
                throw new DecryptionException();
            }
            $out .= $pt;
        }
        return $out;
    }

    /** 按算法分派 AEAD 解密。 */
    private static function aeadDecrypt(int $algo, string $key, string $nonce, string $ct, string $tag, string $aad): string|false
    {
        return match ($algo) {
            Constants::ALGO_AES_256_GCM => Cipher::aesGcmDecrypt($key, $nonce, $ct, $tag, $aad),
            Constants::ALGO_CHACHA20_POLY1305 => Cipher::chacha20Decrypt($key, $nonce, $ct, $tag, $aad),
            default => throw new DecryptionException(),
        };
    }

    /**
     * [P1 security] Best-effort 密钥清零。
     *
     * 优先使用 sodium_memzero（真正覆盖内存），否则手动用 NUL 覆盖。
     * PHP 字符串是可变的（通过引用传入），但 GC 可能保留副本，
     * 因此这只是 best-effort 措施。
     */
    private static function zeroString(string &$s): void
    {
        if ($s === '') {
            return;
        }
        try {
            if (function_exists('sodium_memzero')) {
                sodium_memzero($s);
                return;
            }
        } catch (\Throwable) {
            // sodium_memzero 失败时退回手动清零。
        }
        // 手动清零：用 NUL 覆盖每个字节。
        $len = strlen($s);
        for ($i = 0; $i < $len; $i++) {
            $s[$i] = "\x00";
        }
    }

    /** AES-CBC + HMAC 解密（仅口令模式）。 */
    private static function runCbc(UcxeHeader $h, string $encKey, string $macKey): string
    {
        // CBC 不分块。
        if ($h->chunked) {
            throw new DecryptionException();
        }
        if (strlen($h->iv) !== Constants::CBC_IV_LEN || strlen($h->tag) !== Constants::CBC_MAC_LEN) {
            throw new DecryptionException();
        }
        // HMAC 覆盖 header(8) ‖ iv ‖ ciphertext。
        $hmacMessage = $h->cbcAad() . $h->iv . $h->ciphertext;
        try {
            $pt = Cipher::aesCbcHmacDecrypt($encKey, $macKey, $h->iv, $h->ciphertext, $h->tag, $hmacMessage);
        } catch (UnsupportedException $e) {
            throw $e;
        } catch (\Throwable) {
            throw new DecryptionException();
        }
        if ($pt === false) {
            throw new DecryptionException();
        }
        return $pt;
    }
}
