<?php

/**
 * Unicodex UCX SDK — 对称解密原语（UCX-FORMAT §7.5 / §7.9）
 *
 * 三种算法的底层实现：
 *   - AES-256-GCM：openssl_decrypt('aes-256-gcm')，支持 tag 与 AAD。
 *   - ChaCha20-Poly1305（IETF，12 字节 nonce）：sodium_crypto_aead_chacha20poly1305_ietf。
 *   - AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）：openssl_decrypt('aes-256-cbc')，
 *     HMAC 用 hash_hmac，先做常数时间比对再解密。
 *
 * 任何失败（tag/HMAC 校验失败、解填充失败、扩展缺失）都不在此处暴露细节——
 * 调用方（Decryptor）负责折叠为不透明 DecryptionError。但若是「扩展根本不可用」
 * 这类能力缺失，本类抛 UnsupportedException 以便诚实声明。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Crypto;

use Unicodex\Ucx\Exception\UnsupportedException;

/** 对称解密原语集合。 */
final class Cipher
{
    /** AES-256-GCM 是否可用（需 ext-openssl）。 */
    public static function hasAesGcm(): bool
    {
        return function_exists('openssl_decrypt')
            && in_array('aes-256-gcm', openssl_get_cipher_methods(), true);
    }

    /** AES-256-CBC 是否可用（需 ext-openssl）。 */
    public static function hasAesCbc(): bool
    {
        return function_exists('openssl_decrypt')
            && in_array('aes-256-cbc', openssl_get_cipher_methods(), true);
    }

    /** ChaCha20-Poly1305(IETF) 是否可用（需 ext-sodium）。 */
    public static function hasChaCha20(): bool
    {
        return function_exists('sodium_crypto_aead_chacha20poly1305_ietf_decrypt');
    }

    /**
     * AES-256-GCM 解密。
     *
     * @return string|false 明文，或失败返回 false（tag/AAD 不符）
     * @throws UnsupportedException 无 openssl 时
     */
    public static function aesGcmDecrypt(string $key, string $nonce, string $ciphertext, string $tag, string $aad): string|false
    {
        if (!self::hasAesGcm()) {
            throw new UnsupportedException('AES-256-GCM requires ext-openssl');
        }
        // openssl_decrypt 在 RAW_DATA 模式下不做 base64；tag/aad 显式传入。
        return openssl_decrypt(
            $ciphertext,
            'aes-256-gcm',
            $key,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            $aad
        );
    }

    /**
     * ChaCha20-Poly1305(IETF) 解密。
     *
     * @return string|false 明文，或失败返回 false
     * @throws UnsupportedException 无 sodium 时
     */
    public static function chacha20Decrypt(string $key, string $nonce, string $ciphertext, string $tag, string $aad): string|false
    {
        if (!self::hasChaCha20()) {
            throw new UnsupportedException('ChaCha20-Poly1305 requires ext-sodium');
        }
        // sodium 的 IETF 接口期望「ciphertext ‖ tag」拼接形式。
        $combined = $ciphertext . $tag;
        try {
            $pt = sodium_crypto_aead_chacha20poly1305_ietf_decrypt(
                $combined,
                $aad,
                $nonce,
                $key
            );
        } catch (\SodiumException) {
            return false;
        }
        return $pt; // 失败时 sodium 返回 false
    }

    /**
     * AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）解密。
     *
     * 流程（§7.9）：先用 mac_key 校验 HMAC-SHA256 覆盖 `header(8) ‖ iv ‖ ciphertext`
     * （常数时间比对），通过后再用 enc_key 做 AES-CBC 解密并去 PKCS#7 填充。
     *
     * @param string $encKey      32 字节加密密钥
     * @param string $macKey      32 字节 MAC 密钥
     * @param string $iv          16 字节 IV
     * @param string $ciphertext  密文
     * @param string $tag         32 字节 HMAC 标签
     * @param string $hmacMessage 被 HMAC 覆盖的消息（= header(8) ‖ iv ‖ ciphertext）
     * @return string|false 明文，或失败返回 false
     * @throws UnsupportedException 无 openssl 时
     */
    public static function aesCbcHmacDecrypt(
        string $encKey,
        string $macKey,
        string $iv,
        string $ciphertext,
        string $tag,
        string $hmacMessage
    ): string|false {
        if (!self::hasAesCbc()) {
            throw new UnsupportedException('AES-256-CBC requires ext-openssl');
        }
        // 1) 常数时间校验 HMAC。
        $expected = hash_hmac('sha256', $hmacMessage, $macKey, true);
        if (!hash_equals($expected, $tag)) {
            return false;
        }
        // 2) AES-CBC 解密（OpenSSL 的 aes-256-cbc 默认带 PKCS#7 解填充）。
        $pt = openssl_decrypt(
            $ciphertext,
            'aes-256-cbc',
            $encKey,
            OPENSSL_RAW_DATA,
            $iv
        );
        return $pt;
    }
}
