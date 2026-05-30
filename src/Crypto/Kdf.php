<?php

/**
 * Unicodex UCX SDK — KDF 派生（UCX-FORMAT §7.8 / §8）
 *
 * 口令模式：passphrase 先做 Unicode NFC 归一化（UTF-8 字节）再进 KDF。
 *   - Argon2id：v=0x13，输出 32（AEAD）或 64（CBC）字节。用纯 PHP 实现，
 *     以支持任意 parallelism（libsodium 的 pwhash 锁死 p=1，无法复现 p=4）。
 *   - PBKDF2-HMAC-SHA256：用 PHP 内置 hash_pbkdf2（始终可用），输出 32/64 字节。
 * salt 在解密路径要求恰好 16 字节。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Crypto;

use Unicodex\Ucx\Constants;
use Unicodex\Ucx\Exception\DecryptionException;
use Unicodex\Ucx\Exception\UnsupportedException;

/** 口令 → 对称密钥的 KDF 包装。 */
final class Kdf
{
    /**
     * 对 passphrase 做 NFC 归一化，返回 UTF-8 字节。
     *
     * 优先用 ext-intl 的 Normalizer；否则退回 PHP 自带的 mbstring（PHP 8.1 起
     * 没有内置 NFC，但绝大多数 ASCII 口令无需归一化）。若两者都没有且口令含
     * 非 ASCII 组合字符，会与参考实现产生分歧——此时如实抛 Unsupported。
     */
    public static function normalizeNfc(string $passphrase): string
    {
        if (class_exists(\Normalizer::class)) {
            $n = \Normalizer::normalize($passphrase, \Normalizer::FORM_C);
            if ($n === false) {
                throw new DecryptionException();
            }
            return $n;
        }
        // 无 intl：纯 ASCII 口令在 NFC 下不变，可安全直接返回。
        if (preg_match('//u', $passphrase) === 1 && self::isAscii($passphrase)) {
            return $passphrase;
        }
        // 非 ASCII 且无法 NFC 归一化：拒绝，避免静默用错误字节派生密钥。
        throw new UnsupportedException(
            'NFC normalization of non-ASCII passphrase requires ext-intl (Normalizer)'
        );
    }

    /** 是否全部为 ASCII 字节。 */
    private static function isAscii(string $s): bool
    {
        return preg_match('/[^\x00-\x7F]/', $s) === 0;
    }

    /**
     * 按 UCXE 头部声明的 KDF 派生密钥。
     *
     * @param int    $kdfId      Constants::KDF_*
     * @param array<string,int>|null $params 解析出的 KDF 参数
     * @param string $passphrase 已 NFC 归一化的口令字节
     * @param string $salt       盐（必须 16 字节）
     * @param int    $outLen     32（AEAD）或 64（CBC）
     * @return string 派生密钥
     * @throws UnsupportedException KDF 不被支持（如缺 ext-sodium 的 Argon2）
     * @throws DecryptionException  参数缺失或 salt 长度非法
     */
    public static function derive(
        int $kdfId,
        ?array $params,
        string $passphrase,
        string $salt,
        int $outLen
    ): string {
        // 解密路径要求 salt 恰好 16 字节（§7.8 / §8.3）。
        if (strlen($salt) !== Constants::SALT_LEN) {
            throw new DecryptionException();
        }
        // 空口令拒绝（§8.3）。
        if ($passphrase === '') {
            throw new DecryptionException();
        }

        switch ($kdfId) {
            case Constants::KDF_ARGON2ID:
                if ($params === null) {
                    throw new DecryptionException();
                }
                if (!Argon2id::isAvailable()) {
                    throw new UnsupportedException('Argon2id requires ext-sodium (BLAKE2b)');
                }
                return Argon2id::derive(
                    $passphrase,
                    $salt,
                    $params['mem_kib'],
                    $params['time'],
                    $params['parallelism'],
                    $outLen
                );

            case Constants::KDF_PBKDF2_HMAC_SHA256:
                if ($params === null) {
                    throw new DecryptionException();
                }
                // hash_pbkdf2 的 $raw_output=true 返回原始字节；$length=0 时取摘要全长，
                // 这里显式给出 $outLen。
                return hash_pbkdf2(
                    'sha256',
                    $passphrase,
                    $salt,
                    $params['iterations'],
                    $outLen,
                    true
                );

            default:
                // KDF_NONE 不应进入派生路径。
                throw new UnsupportedException('unsupported KDF id');
        }
    }
}
