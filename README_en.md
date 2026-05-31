English | [中文](README.md)

# Unicodex UCX SDK for PHP

A read-only PHP SDK for parsing, validating, and decrypting Unicodex `.ucx` novel containers.
Implements the read-only reader subset of the [SDK-API.md](../SDK-API.md) contract:
**parse + integrity (BLAKE3) + verify (Ed25519 two-layer signature verification) + decrypt (UCXE decryption)**.
Does not implement writing / signing / encryption.

Byte-level behavior strictly aligns with [UCX-FORMAT.md](../UCX-FORMAT.md).

- Namespace: `Unicodex\Ucx` (PSR-4)
- PHP: >= 8.1
- License: MIT

---

## Installation

### Composer

```bash
composer require unicodex/ucx
```

```php
require 'vendor/autoload.php';
use Unicodex\Ucx\Ucx;
```

### Without Composer (Self-contained)

This SDK provides a standalone autoloader that can be used without Composer:

```php
require '/path/to/sdk/php/autoload.php';
use Unicodex\Ucx\Ucx;
```

### Runtime Extension Dependencies

| Capability | Required Extension | Behavior When Missing |
|------|-----------|-------------|
| Parsing, Integrity (BLAKE3) | None (pure PHP BLAKE3 built-in) | Always available |
| Signature Verification (Ed25519) | `ext-sodium` | `verifySignatures()` throws `UnsupportedException` |
| AES-256-GCM Decryption | `ext-openssl` | Decryption with this algorithm throws `UnsupportedException` |
| ChaCha20-Poly1305 Decryption | `ext-sodium` | Decryption with this algorithm throws `UnsupportedException` |
| AES-256-CBC Decryption | `ext-openssl` | Decryption with this algorithm throws `UnsupportedException` |
| Argon2id Passphrase Derivation | `ext-sodium` (uses its BLAKE2b) | Argon2id passphrase decryption throws `UnsupportedException` |
| PBKDF2 Passphrase Derivation | None (PHP built-in `hash_pbkdf2`) | Always available |
| Passphrase NFC Normalization (non-ASCII) | `ext-intl` (`Normalizer`) | Non-ASCII passphrases throw `UnsupportedException`; ASCII passphrases always work |

> Most PHP distributions ship with `ext-sodium` and `ext-openssl`, so this SDK can typically reach **L3** (full decryption).

---

## Usage Examples

### Opening and Reading Metadata

```php
use Unicodex\Ucx\Ucx;

$archive = Ucx::open('/path/to/novel.ucx');
// Or from in-memory bytes: $archive = Ucx::openBytes($bytes);

echo $archive->codex->title->main;          // Book title
echo $archive->codex->creators[0]->name;    // Author
echo $archive->codex->language;             // BCP-47 language

foreach ($archive->chapters() as $ch) {
    echo "{$ch->title}  ->  {$ch->path}\n";
}

$text = $archive->readChapterText('chapter-001.md');
```

### Integrity Verification (BLAKE3 vs MANIFEST)

```php
$result = $archive->verifyIntegrity();
if ($result->valid) {
    echo "all files intact\n";
}
foreach ($result->entries as $e) {
    printf("%s  valid=%s\n", $e->name, $e->valid ? 'true' : 'false');
}
```

### Signature Verification (Ed25519 Two-Layer)

```php
use Unicodex\Ucx\Model\SignatureStatus;

$sig = $archive->verifySignatures();
if ($sig->status === SignatureStatus::VERIFIED) {
    foreach ($sig->signers as $s) {
        echo "{$s->signerId} ({$s->subjectCn}) fingerprint={$s->fingerprint}\n";
    }
}
```

Status follows UCX-FORMAT section 6: both layers present -> any failure means `INVALID`; only one layer valid -> `VALID_WITH_WARNINGS`; neither present -> `UNSIGNED`.

### Decrypting UCXE (Direct Key / Passphrase)

```php
// Direct key (KDF=None; AES-CBC is rejected in this mode)
$plain = Ucx::decryptWithKey($ucxeBytes, $key /* 32 bytes */);

// Passphrase (NFC normalization -> Argon2id/PBKDF2 -> AEAD/CBC)
$plain = Ucx::decryptWithPassphrase($ucxeBytes, 'my passphrase');

// Convenience: read and decrypt a chapter directly from the archive
$plain = $archive->readChapterDecryptedWithKey('chapter-002.md', $key);
```

All decryption failures are uniformly collapsed into an opaque `DecryptionException` (with fixed message `decryption failed`), without leaking the specific cause, to prevent decryption oracle attacks.

### Capability Query

```php
$caps = Ucx::capabilities();
var_dump($caps->toArray());
// parse/integrity are always true; the rest are dynamically determined based on available extensions in the current runtime.
```

---

## Capability Matrix

`Ucx::capabilities()` returns a boolean set that **dynamically probes** the current runtime environment. The table below shows the target capabilities (L3) when all extensions (`ext-sodium` + `ext-openssl`) are installed:

| Field | Value (with all extensions) | Description |
|------|------------------|------|
| `parse` | `true` | Pure PHP, always available |
| `integrity` | `true` | Pure PHP BLAKE3, always available |
| `verifySignatures` | `true` | Requires `ext-sodium` |
| `decryptDirectKey` | `true` | Requires `ext-openssl` (GCM) or `ext-sodium` (ChaCha20) |
| `decryptPassphrase` | `true` | Requires symmetric algorithm extension + KDF |
| `algorithms` | `["AES-256-GCM","AES-256-CBC","ChaCha20-Poly1305"]` | Actually available subset |
| `kdfs` | `["argon2id","pbkdf2"]` | Argon2id requires `ext-sodium`; PBKDF2 always available |

Levels (SDK-API.md section 7):
- **L1 Parse**: open/codex/structure/chapters/readChapter/listFiles/verifyIntegrity
- **L2 Verify**: + verifySignatures (Ed25519 two-layer)
- **L3 Decrypt**: + decryptWithKey / decryptWithPassphrase

---

## Running Tests

Requires `testdata/` (included with the SDK).

PHPUnit:

```bash
composer install
vendor/bin/phpunit
```

Or the standalone runner without PHPUnit:

```bash
php tests/run.php
```

Tests cover T1-T10 from SDK-API.md section 8, with assertions taken from `testdata/expected.json`.
Test cases that do not meet the corresponding capability level are skipped with a printed reason (honest declaration).

---

## Limitations (Known Limitations / Implementation Trade-offs)

1. **Pure PHP BLAKE3**: To ensure integrity verification works with zero native extensions, BLAKE3 is implemented in pure PHP
   (correctness verified against the official `blake3` reference library at every chunk size, including multi-chunk). The trade-off is slower hashing for large files;
   this is perfectly adequate for reader scenarios (chapters, MANIFEST, ZIP segments).

2. **Pure PHP Argon2id**: `ext-sodium`'s `sodium_crypto_pwhash` **hard-codes Argon2id parallelism to 1**, making it impossible to reproduce the UCX default of `p=4`; `password_hash(PASSWORD_ARGON2ID)` does not allow specifying a salt and only returns an encoded string, so it cannot be used as a KDF. Therefore, Argon2id is implemented in pure PHP
   (RFC 9106), reusing `ext-sodium`'s BLAKE2b as the underlying H/H'.
   - This implementation has been verified against the **RFC 9106 official test vectors** and the real fixture `plain-pass.ucxe`.
   - **Performance**: Pure PHP + m=64 MiB Argon2id single derivation is slow (possibly several seconds to tens of seconds, depending on the machine).
     If your runtime only needs PBKDF2 passphrase fixtures, use PHP's built-in `hash_pbkdf2`, which avoids this overhead.
   - If the runtime **lacks `ext-sodium`**, Argon2id passphrase decryption is unavailable and will throw `UnsupportedException`
     (PBKDF2 passphrase decryption remains available).

3. **Built-in Minimal ZIP / DER Parsers**: For self-containment (no hard dependency on `ext-zip` / phpseclib), the SDK includes
   a ZIP reader covering only the features required by UCX (STORED/DEFLATE, standard non-ZIP64 EOCD/CD) and a
   minimal DER/X.509 parser (extracting only Ed25519 SPKI, validity, and CN). No X.509 path validation is performed
   (consistent with the reference verifier: trust embedded public keys; trust policy is delegated to the application layer).

4. **NFC Normalization**: NFC normalization of non-ASCII passphrases requires `ext-intl`. Pure ASCII passphrases do not need normalization and
   always work. If `ext-intl` is missing and the passphrase contains non-ASCII combining characters, `UnsupportedException` is thrown --
   incorrect bytes are never silently used for key derivation.

5. **Signature Algorithms**: Only Ed25519 (two-layer) is implemented, consistent with the reference implementation; RSA/ECDSA mentioned in the documentation are not implemented.

6. **64-bit Platform**: This SDK assumes 64-bit PHP (`PHP_INT_SIZE === 8`). On 32-bit PHP, `unpack('P')` and other 64-bit integer operations are unavailable, and UCXE u64 length fields and Argon2 64-bit arithmetic will not work correctly.

---

## Versioning

This SDK follows `X.Y.Z` versioning (see project ADR-012):
- **`X.Y`** (first two digits) = the supported **UCX standard version** (major.minor). **Same first two digits => supports the same UCX standard with the same public API**.
- **`Z`** (last digit) = the SDK's own patch number (bug fixes only, no public API changes).

Current version **0.4.0** corresponds to UCX standard **0.4.x**. When the UCX standard upgrades to the next minor (e.g., 0.5), a new SDK line (0.5.x) will be created,
while the old standard line (0.4.x) **continues to receive patches and is not deprecated** (similar to Python's parallel maintenance of multiple version series).
