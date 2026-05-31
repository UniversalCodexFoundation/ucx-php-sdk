<?php

/**
 * Unicodex UCX SDK — 一致性测试 T1–T10（SDK-API.md §8）
 *
 * 断言全部来自 testdata/expected.json 与 SDK-API.md §8。运行需要 PHPUnit。
 * 未达对应能力等级时（如缺 ext-sodium 导致无法验签/解密 Argon2 夹具），
 * 用 markTestSkipped 跳过并说明，对齐「诚实声明」原则。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Tests;

use PHPUnit\Framework\TestCase;
use Unicodex\Ucx\Crypto\Argon2id;
use Unicodex\Ucx\Crypto\Cipher;
use Unicodex\Ucx\Exception\DecryptionException;
use Unicodex\Ucx\Internal\Ed25519;
use Unicodex\Ucx\Model\SignatureStatus;
use Unicodex\Ucx\Ucx;

final class ConformanceTest extends TestCase
{
    /** testdata 目录（SDK 自带副本）。 */
    private static function dataDir(): string
    {
        return __DIR__ . '/../testdata';
    }

    /** 读 testdata 下的二进制夹具。 */
    private static function fixture(string $name): string
    {
        $path = self::dataDir() . '/' . $name;
        $data = file_get_contents($path);
        self::assertNotFalse($data, "missing fixture: {$name}");
        return $data;
    }

    /** 期望明文（45 字节）。 */
    private const PLAINTEXT = "The quick brown fox jumps over the lazy dog.\n";

    /** T7/T8/T10 用直接密钥（base64 解码后 32 字节）。 */
    private const KEY_B64 = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';

    // ---- T1：codex 元数据 ----
    public function testT1Codex(): void
    {
        $archive = Ucx::openBytes(self::fixture('sample.ucx'));
        $codex = $archive->codex;
        self::assertSame('urn:ucx:fe944340-2d18-4346-ba19-f291e7b00604', $codex->ucxId);
        self::assertSame('Sample Novel', $codex->title->main);
        self::assertSame('UCX Team', $codex->creators[0]->name);
        self::assertSame('author', $codex->creators[0]->role);
        self::assertSame('en', $codex->language);
    }

    // ---- T2：chapters 扁平化 ----
    public function testT2Chapters(): void
    {
        $archive = Ucx::openBytes(self::fixture('sample.ucx'));
        $chapters = $archive->chapters();
        self::assertCount(1, $chapters);
        self::assertSame('第一章', $chapters[0]->title);
        self::assertSame('chapter-001.md', $chapters[0]->file);
        self::assertSame('content/chapter-001.md', $chapters[0]->path);
    }

    // ---- T3：章节正文 ----
    public function testT3ChapterText(): void
    {
        $archive = Ucx::openBytes(self::fixture('sample.ucx'));
        $text = $archive->readChapterText('chapter-001.md');
        self::assertSame("# Chapter One\n\nThe quick brown fox jumps over the lazy dog.\n", $text);
    }

    // ---- T4：完整性（BLAKE3 + Base64） ----
    public function testT4Integrity(): void
    {
        $archive = Ucx::openBytes(self::fixture('sample.ucx'));
        $result = $archive->verifyIntegrity();
        self::assertTrue($result->valid);
        self::assertCount(3, $result->entries);
        foreach ($result->entries as $entry) {
            self::assertTrue($entry->valid, "entry not valid: {$entry->name}");
        }
        // 抽查一个期望的 Base64 摘要。
        $byName = [];
        foreach ($result->entries as $e) {
            $byName[$e->name] = $e->actual;
        }
        self::assertSame('hDx0KxVez4D1mSuDWyGrug4FintPE+zAcxN9ZGAtDmk=', $byName['metadata/codex.json']);
    }

    // ---- T5：双层签名验证（VERIFIED） ----
    public function testT5VerifiedSignature(): void
    {
        if (!Ed25519::isAvailable()) {
            self::markTestSkipped('ext-sodium not available: cannot verify Ed25519 signatures (L2 capability).');
        }
        $archive = Ucx::openBytes(self::fixture('sample-signed.ucx'));
        $result = $archive->verifySignatures();
        self::assertSame(SignatureStatus::VERIFIED, $result->status);
        self::assertTrue($result->layer1Valid);
        self::assertTrue($result->layer2Valid);
        // 找到 AUTHOR 签名者。
        $author = null;
        foreach ($result->signers as $s) {
            if ($s->signerId === 'AUTHOR') {
                $author = $s;
            }
        }
        self::assertNotNull($author, 'AUTHOR signer not found');
        self::assertSame('UCX Sample Signer', $author->subjectCn);
        self::assertSame(
            'c7eda2f7b775e395c583c220ff171a7b22c1c0ce3c887b9a3db3d74c944219d0',
            $author->fingerprint
        );
        // [P1] 断言证书类型为 self-signed（对齐 expected.json 的 certType 字段）。
        self::assertSame('self-signed', $author->certType);
    }

    // ---- T6：未签名归档 ----
    public function testT6Unsigned(): void
    {
        if (!Ed25519::isAvailable()) {
            self::markTestSkipped('ext-sodium not available: verifySignatures requires Ed25519.');
        }
        $archive = Ucx::openBytes(self::fixture('sample.ucx'));
        $result = $archive->verifySignatures();
        self::assertSame(SignatureStatus::UNSIGNED, $result->status);
    }

    // ---- T7：AES-256-GCM 直接密钥解密 ----
    public function testT7DecryptAesGcm(): void
    {
        if (!Cipher::hasAesGcm()) {
            self::markTestSkipped('ext-openssl AES-256-GCM not available.');
        }
        $key = base64_decode(self::KEY_B64, true);
        $pt = Ucx::decryptWithKey(self::fixture('plain-aesgcm.ucxe'), $key);
        self::assertSame(self::PLAINTEXT, $pt);
    }

    // ---- T8：ChaCha20-Poly1305 直接密钥解密 ----
    public function testT8DecryptChaCha(): void
    {
        if (!Cipher::hasChaCha20()) {
            self::markTestSkipped('ext-sodium ChaCha20-Poly1305 not available.');
        }
        $key = base64_decode(self::KEY_B64, true);
        $pt = Ucx::decryptWithKey(self::fixture('plain-chacha.ucxe'), $key);
        self::assertSame(self::PLAINTEXT, $pt);
    }

    // ---- T9：Argon2id 口令解密（AES-GCM） ----
    public function testT9DecryptPassphrase(): void
    {
        if (!Cipher::hasAesGcm()) {
            self::markTestSkipped('ext-openssl AES-256-GCM not available.');
        }
        if (!Argon2id::isAvailable()) {
            self::markTestSkipped('ext-sodium (BLAKE2b) not available: pure-PHP Argon2id needs it.');
        }
        $pt = Ucx::decryptWithPassphrase(self::fixture('plain-pass.ucxe'), 'sdktest-passphrase');
        self::assertSame(self::PLAINTEXT, $pt);
    }

    // ---- T10：篡改密文应抛 DecryptionException ----
    public function testT10TamperRejected(): void
    {
        if (!Cipher::hasAesGcm()) {
            self::markTestSkipped('ext-openssl AES-256-GCM not available.');
        }
        $key = base64_decode(self::KEY_B64, true);
        $ucxe = self::fixture('plain-aesgcm.ucxe');
        // 翻转最后一个字节（tag 区），破坏认证。
        $ucxe[strlen($ucxe) - 1] = chr(ord($ucxe[strlen($ucxe) - 1]) ^ 0xFF);
        $this->expectException(DecryptionException::class);
        Ucx::decryptWithKey($ucxe, $key);
    }
}
