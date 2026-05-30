<?php

/**
 * Unicodex UCX SDK — Ed25519 验签封装
 *
 * 通过 ext-sodium 的 sodium_crypto_sign_verify_detached 验证 Ed25519 签名。
 * 公钥从 X.509 证书的 SPKI 取得（32 字节原始 key）。若无 ext-sodium，验签
 * 能力不可用——由调用方诚实声明并抛 Unsupported。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

/** Ed25519 验签助手。 */
final class Ed25519
{
    /** 是否可用（需 ext-sodium）。 */
    public static function isAvailable(): bool
    {
        return function_exists('sodium_crypto_sign_verify_detached');
    }

    /**
     * 验证 detached Ed25519 签名。
     *
     * @param string $message   被签名的原始字节
     * @param string $signature 64 字节签名
     * @param string $publicKey 32 字节原始公钥
     * @return bool true 表示验证通过
     */
    public static function verify(string $message, string $signature, string $publicKey): bool
    {
        if (!self::isAvailable()) {
            return false;
        }
        if (strlen($signature) !== 64 || strlen($publicKey) !== 32) {
            return false;
        }
        try {
            return sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
        } catch (\SodiumException) {
            return false;
        }
    }
}
