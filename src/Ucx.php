<?php

/**
 * Unicodex UCX SDK — 顶层门面（SDK-API.md §4）
 *
 * 暴露模块级操作：open/openBytes、isUcxe、decryptWithKey/decryptWithPassphrase、
 * capabilities。命名遵循 PHP 的 camelCase 方法约定（SDK-API.md §2）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx;

use Unicodex\Ucx\Crypto\Argon2id;
use Unicodex\Ucx\Crypto\Cipher;
use Unicodex\Ucx\Crypto\Decryptor;
use Unicodex\Ucx\Internal\Ed25519;
use Unicodex\Ucx\Model\Capabilities;

/** Unicodex UCX 只读阅读器门面。 */
final class Ucx
{
    /** 工具类，禁止实例化。 */
    private function __construct()
    {
    }

    /**
     * 从磁盘路径打开 .ucx。
     *
     * @throws Exception\IoException
     * @throws Exception\InvalidFormatException
     * @throws Exception\ParseException
     */
    public static function open(string $path): UcxArchive
    {
        return UcxArchive::open($path);
    }

    /**
     * 从内存字节打开 .ucx。
     *
     * @throws Exception\InvalidFormatException
     * @throws Exception\ParseException
     */
    public static function openBytes(string $data): UcxArchive
    {
        return UcxArchive::openBytes($data);
    }

    /** 前 4 字节是否 == UCXE magic。 */
    public static function isUcxe(string $data): bool
    {
        return strlen($data) >= 4
            && substr($data, 0, 4) === pack('C*', ...Constants::UCXE_MAGIC);
    }

    /**
     * 直接密钥解密（KDF=None；AES-CBC 在此模式被拒）。
     *
     * @param string $key 32 字节密钥
     * @throws Exception\DecryptionException
     * @throws Exception\UnsupportedException
     */
    public static function decryptWithKey(string $ucxe, string $key): string
    {
        return Decryptor::decryptWithKey($ucxe, $key);
    }

    /**
     * 口令模式解密（NFC 归一化 → KDF → AEAD/CBC）。
     *
     * @throws Exception\DecryptionException
     * @throws Exception\UnsupportedException
     */
    public static function decryptWithPassphrase(string $ucxe, string $passphrase): string
    {
        return Decryptor::decryptWithPassphrase($ucxe, $passphrase);
    }

    /**
     * 报告本 SDK 在「当前运行环境」下的能力（如实声明）。
     *
     * - parse / integrity 恒 true（纯 PHP BLAKE3，无需任何扩展）。
     * - verifySignatures 需 ext-sodium（Ed25519）。
     * - decryptDirectKey 需相应算法扩展（GCM/ChaCha20）。
     * - decryptPassphrase 还需 KDF：Argon2id 需 ext-sodium（BLAKE2b），
     *   PBKDF2 始终可用（PHP 内置）。
     */
    public static function capabilities(): Capabilities
    {
        // 探测各算法可用性。
        $hasGcm = Cipher::hasAesGcm();
        $hasChaCha = Cipher::hasChaCha20();
        $hasCbc = Cipher::hasAesCbc();

        $algorithms = [];
        if ($hasGcm) {
            $algorithms[] = 'AES-256-GCM';
        }
        if ($hasCbc) {
            $algorithms[] = 'AES-256-CBC';
        }
        if ($hasChaCha) {
            $algorithms[] = 'ChaCha20-Poly1305';
        }

        // KDF：PBKDF2 恒可用；Argon2id 需 sodium 的 BLAKE2b。
        $kdfs = [];
        $hasArgon2 = Argon2id::isAvailable();
        if ($hasArgon2) {
            $kdfs[] = 'argon2id';
        }
        $kdfs[] = 'pbkdf2';

        // 直接密钥解密：至少有一个 AEAD 算法可用即可。
        $decryptDirectKey = $hasGcm || $hasChaCha;
        // 口令解密：需要一个 AEAD（或 CBC）+ 至少一个 KDF。
        // 由于 PBKDF2 恒可用，只要有任一对称算法可用即可口令解密（用 PBKDF2 的夹具）；
        // 但 Argon2id 夹具还额外需要 sodium。这里保守地：有 AEAD/CBC 即可口令解密。
        $decryptPassphrase = $hasGcm || $hasChaCha || $hasCbc;

        // 验签：需 Ed25519（sodium）。
        $verifySignatures = Ed25519::isAvailable();

        return new Capabilities(
            parse: true,
            integrity: true,
            verifySignatures: $verifySignatures,
            decryptDirectKey: $decryptDirectKey,
            decryptPassphrase: $decryptPassphrase,
            algorithms: $algorithms,
            kdfs: $kdfs,
        );
    }
}
