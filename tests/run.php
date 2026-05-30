<?php

/**
 * Unicodex UCX SDK — 独立一致性测试运行器（无需 PHPUnit）
 *
 * 用途：在没有 Composer/PHPUnit 的环境下也能跑 T1–T10。
 * 运行：php tests/run.php
 *
 * 逻辑与 tests/ConformanceTest.php 等价；输出每个用例 PASS/FAIL/SKIP，
 * 末尾给出汇总。退出码：全部通过为 0，否则为 1。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

require __DIR__ . '/../autoload.php';

use Unicodex\Ucx\Crypto\Argon2id;
use Unicodex\Ucx\Crypto\Cipher;
use Unicodex\Ucx\Exception\DecryptionException;
use Unicodex\Ucx\Internal\Blake3;
use Unicodex\Ucx\Internal\Ed25519;
use Unicodex\Ucx\Model\SignatureStatus;
use Unicodex\Ucx\Ucx;

$dataDir = __DIR__ . '/../testdata';
$plaintext = "The quick brown fox jumps over the lazy dog.\n";
$keyB64 = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';

$pass = 0;
$fail = 0;
$skip = 0;

/** 读夹具。 */
$fx = static function (string $name) use ($dataDir): string {
    $d = file_get_contents($dataDir . '/' . $name);
    if ($d === false) {
        throw new RuntimeException("missing fixture: {$name}");
    }
    return $d;
};

/** 断言相等。 */
function check(string $name, $expected, $actual): bool
{
    global $pass, $fail;
    if ($expected === $actual) {
        echo "  PASS  {$name}\n";
        $pass++;
        return true;
    }
    echo "  FAIL  {$name}\n";
    echo '        expected: ' . var_export($expected, true) . "\n";
    echo '        actual:   ' . var_export($actual, true) . "\n";
    $fail++;
    return false;
}

function ok(string $name, bool $cond): bool
{
    global $pass, $fail;
    if ($cond) {
        echo "  PASS  {$name}\n";
        $pass++;
        return true;
    }
    echo "  FAIL  {$name}\n";
    $fail++;
    return false;
}

function skip(string $name, string $why): void
{
    global $skip;
    echo "  SKIP  {$name} ({$why})\n";
    $skip++;
}

echo "Unicodex UCX PHP SDK — conformance runner\n";
echo "PHP " . PHP_VERSION . " | sodium=" . (Ed25519::isAvailable() ? 'yes' : 'no')
    . " | openssl-gcm=" . (Cipher::hasAesGcm() ? 'yes' : 'no')
    . " | chacha=" . (Cipher::hasChaCha20() ? 'yes' : 'no') . "\n\n";

// ---- BLAKE3 自检（确保纯 PHP BLAKE3 与已知期望摘要一致）----
echo "[BLAKE3 self-test]\n";
$blake3Vectors = [
    '' => 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262',
    'abc' => '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85',
];
foreach ($blake3Vectors as $in => $hex) {
    ok("blake3('" . $in . "')", bin2hex(Blake3::hash($in)) === $hex);
}

echo "\n[T1] codex metadata\n";
try {
    $a = Ucx::openBytes($fx('sample.ucx'));
    $c = $a->codex;
    check('T1.ucxId', 'urn:ucx:fe944340-2d18-4346-ba19-f291e7b00604', $c->ucxId);
    check('T1.title', 'Sample Novel', $c->title->main);
    check('T1.creator.name', 'UCX Team', $c->creators[0]->name);
    check('T1.creator.role', 'author', $c->creators[0]->role);
    check('T1.language', 'en', $c->language);
} catch (Throwable $e) {
    ok('T1 (exception: ' . $e->getMessage() . ')', false);
}

echo "\n[T2] chapters\n";
try {
    $a = Ucx::openBytes($fx('sample.ucx'));
    $ch = $a->chapters();
    ok('T2.count==1', count($ch) === 1);
    if ($ch) {
        check('T2.title', '第一章', $ch[0]->title);
        check('T2.file', 'chapter-001.md', $ch[0]->file);
        check('T2.path', 'content/chapter-001.md', $ch[0]->path);
    }
} catch (Throwable $e) {
    ok('T2 (exception: ' . $e->getMessage() . ')', false);
}

echo "\n[T3] chapter text\n";
try {
    $a = Ucx::openBytes($fx('sample.ucx'));
    check('T3.text', "# Chapter One\n\nThe quick brown fox jumps over the lazy dog.\n", $a->readChapterText('chapter-001.md'));
} catch (Throwable $e) {
    ok('T3 (exception: ' . $e->getMessage() . ')', false);
}

echo "\n[T4] integrity\n";
try {
    $a = Ucx::openBytes($fx('sample.ucx'));
    $r = $a->verifyIntegrity();
    ok('T4.valid', $r->valid);
    ok('T4.count==3', count($r->entries) === 3);
    $map = [];
    foreach ($r->entries as $e) {
        $map[$e->name] = $e->actual;
    }
    check('T4.codex.digest', 'hDx0KxVez4D1mSuDWyGrug4FintPE+zAcxN9ZGAtDmk=', $map['metadata/codex.json'] ?? null);
} catch (Throwable $e) {
    ok('T4 (exception: ' . $e->getMessage() . ')', false);
}

echo "\n[T5] signed verification\n";
if (!Ed25519::isAvailable()) {
    skip('T5', 'ext-sodium missing');
} else {
    try {
        $a = Ucx::openBytes($fx('sample-signed.ucx'));
        $r = $a->verifySignatures();
        ok('T5.status==VERIFIED', $r->status === SignatureStatus::VERIFIED);
        ok('T5.layer1Valid', $r->layer1Valid);
        ok('T5.layer2Valid', $r->layer2Valid);
        $author = null;
        foreach ($r->signers as $s) {
            if ($s->signerId === 'AUTHOR') {
                $author = $s;
            }
        }
        ok('T5.author present', $author !== null);
        if ($author) {
            check('T5.subjectCn', 'UCX Sample Signer', $author->subjectCn);
            check('T5.fingerprint', 'c7eda2f7b775e395c583c220ff171a7b22c1c0ce3c887b9a3db3d74c944219d0', $author->fingerprint);
        }
    } catch (Throwable $e) {
        ok('T5 (exception: ' . $e->getMessage() . ')', false);
    }
}

echo "\n[T6] unsigned\n";
if (!Ed25519::isAvailable()) {
    skip('T6', 'ext-sodium missing');
} else {
    try {
        $a = Ucx::openBytes($fx('sample.ucx'));
        ok('T6.status==UNSIGNED', $a->verifySignatures()->status === SignatureStatus::UNSIGNED);
    } catch (Throwable $e) {
        ok('T6 (exception: ' . $e->getMessage() . ')', false);
    }
}

echo "\n[T7] decrypt AES-256-GCM (direct key)\n";
if (!Cipher::hasAesGcm()) {
    skip('T7', 'openssl AES-GCM missing');
} else {
    try {
        $key = base64_decode($keyB64, true);
        check('T7.plaintext', $plaintext, Ucx::decryptWithKey($fx('plain-aesgcm.ucxe'), $key));
    } catch (Throwable $e) {
        ok('T7 (exception: ' . $e->getMessage() . ')', false);
    }
}

echo "\n[T8] decrypt ChaCha20-Poly1305 (direct key)\n";
if (!Cipher::hasChaCha20()) {
    skip('T8', 'sodium ChaCha20 missing');
} else {
    try {
        $key = base64_decode($keyB64, true);
        check('T8.plaintext', $plaintext, Ucx::decryptWithKey($fx('plain-chacha.ucxe'), $key));
    } catch (Throwable $e) {
        ok('T8 (exception: ' . $e->getMessage() . ')', false);
    }
}

echo "\n[T9] decrypt passphrase (Argon2id + AES-GCM)\n";
if (!Cipher::hasAesGcm()) {
    skip('T9', 'openssl AES-GCM missing');
} elseif (!Argon2id::isAvailable()) {
    skip('T9', 'sodium BLAKE2b missing (pure-PHP Argon2id needs it)');
} else {
    try {
        check('T9.plaintext', $plaintext, Ucx::decryptWithPassphrase($fx('plain-pass.ucxe'), 'sdktest-passphrase'));
    } catch (Throwable $e) {
        ok('T9 (exception: ' . $e->getMessage() . ')', false);
    }
}

echo "\n[T10] tampered ciphertext rejected\n";
if (!Cipher::hasAesGcm()) {
    skip('T10', 'openssl AES-GCM missing');
} else {
    try {
        $key = base64_decode($keyB64, true);
        $u = $fx('plain-aesgcm.ucxe');
        $u[strlen($u) - 1] = chr(ord($u[strlen($u) - 1]) ^ 0xFF);
        $threw = false;
        try {
            Ucx::decryptWithKey($u, $key);
        } catch (DecryptionException) {
            $threw = true;
        }
        ok('T10.DecryptionException thrown', $threw);
    } catch (Throwable $e) {
        ok('T10 (exception: ' . $e->getMessage() . ')', false);
    }
}

echo "\n========================================\n";
echo "PASS={$pass}  FAIL={$fail}  SKIP={$skip}\n";
exit($fail === 0 ? 0 : 1);
