[English](README_en.md) | 中文

# Unicodex UCX SDK for PHP

只读的 PHP SDK，用于解析、校验与解密 Unicodex `.ucx` 小说容器。
实现 [SDK-API.md](../SDK-API.md) 契约的只读阅读器子集：
**parse（解析） + integrity（BLAKE3 完整性） + verify（Ed25519 双层签名验证） + decrypt（UCXE 解密）**。
不实现写入 / 签名 / 加密。

字节级行为严格对齐 [UCX-FORMAT.md](../UCX-FORMAT.md)。

- 命名空间：`Unicodex\Ucx`（PSR-4）
- PHP：>= 8.1
- 许可：MIT OR Apache-2.0

---

## 安装

### Composer

```bash
composer require unicodex/ucx
```

```php
require 'vendor/autoload.php';
use Unicodex\Ucx\Ucx;
```

### 无 Composer（自包含）

本 SDK 提供独立自动加载器，无需 Composer 即可使用：

```php
require '/path/to/sdk/php/autoload.php';
use Unicodex\Ucx\Ucx;
```

### 运行时扩展依赖

| 能力 | 需要的扩展 | 缺失时的行为 |
|------|-----------|-------------|
| 解析、完整性（BLAKE3） | 无（纯 PHP BLAKE3 内置） | 始终可用 |
| 验签（Ed25519） | `ext-sodium` | `verifySignatures()` 抛 `UnsupportedException` |
| AES-256-GCM 解密 | `ext-openssl` | 该算法解密抛 `UnsupportedException` |
| ChaCha20-Poly1305 解密 | `ext-sodium` | 该算法解密抛 `UnsupportedException` |
| AES-256-CBC 解密 | `ext-openssl` | 该算法解密抛 `UnsupportedException` |
| Argon2id 口令派生 | `ext-sodium`（用其 BLAKE2b） | Argon2id 口令解密抛 `UnsupportedException` |
| PBKDF2 口令派生 | 无（PHP 内置 `hash_pbkdf2`） | 始终可用 |
| 口令 NFC 归一化（非 ASCII） | `ext-intl`（`Normalizer`） | 非 ASCII 口令抛 `UnsupportedException`；ASCII 口令始终可用 |

> 大多数发行版的 PHP 都自带 `ext-sodium` 与 `ext-openssl`，因此本 SDK 通常可达到 **L3**（完整解密）。

---

## 用法示例

### 打开与读取元数据

```php
use Unicodex\Ucx\Ucx;

$archive = Ucx::open('/path/to/novel.ucx');
// 或从内存字节：$archive = Ucx::openBytes($bytes);

echo $archive->codex->title->main;          // 书名
echo $archive->codex->creators[0]->name;    // 作者
echo $archive->codex->language;             // BCP-47 语言

foreach ($archive->chapters() as $ch) {
    echo "{$ch->title}  ->  {$ch->path}\n";
}

$text = $archive->readChapterText('chapter-001.md');
```

### 完整性校验（BLAKE3 vs MANIFEST）

```php
$result = $archive->verifyIntegrity();
if ($result->valid) {
    echo "all files intact\n";
}
foreach ($result->entries as $e) {
    printf("%s  valid=%s\n", $e->name, $e->valid ? 'true' : 'false');
}
```

### 签名验证（Ed25519 双层）

```php
use Unicodex\Ucx\Model\SignatureStatus;

$sig = $archive->verifySignatures();
if ($sig->status === SignatureStatus::VERIFIED) {
    foreach ($sig->signers as $s) {
        echo "{$s->signerId} ({$s->subjectCn}) fingerprint={$s->fingerprint}\n";
    }
}
```

状态遵循 UCX-FORMAT §6：两层都在→任一失败即 `INVALID`；仅一层有效→`VALID_WITH_WARNINGS`；都不在→`UNSIGNED`。

### 解密 UCXE（直接密钥 / 口令）

```php
// 直接密钥（KDF=None；AES-CBC 在此模式被拒）
$plain = Ucx::decryptWithKey($ucxeBytes, $key /* 32 字节 */);

// 口令（NFC 归一化 → Argon2id/PBKDF2 → AEAD/CBC）
$plain = Ucx::decryptWithPassphrase($ucxeBytes, 'my passphrase');

// 便捷：直接从归档读取并解密章节
$plain = $archive->readChapterDecryptedWithKey('chapter-002.md', $key);
```

所有解密失败统一折叠为不透明的 `DecryptionException`（固定文案 `decryption failed`），不泄露具体原因，以防止解密预言机攻击。

### 能力查询

```php
$caps = Ucx::capabilities();
var_dump($caps->toArray());
// parse/integrity 恒 true；其余依当前运行环境的扩展动态判定。
```

---

## 能力矩阵（capabilities）

`Ucx::capabilities()` 返回的布尔集会**动态探测**当前运行环境。下表为「装齐 `ext-sodium` + `ext-openssl`」时的目标能力（L3）：

| 字段 | 值（装齐扩展时） | 说明 |
|------|------------------|------|
| `parse` | `true` | 纯 PHP，恒可用 |
| `integrity` | `true` | 纯 PHP BLAKE3，恒可用 |
| `verifySignatures` | `true` | 需 `ext-sodium` |
| `decryptDirectKey` | `true` | 需 `ext-openssl`（GCM）或 `ext-sodium`（ChaCha20） |
| `decryptPassphrase` | `true` | 需对称算法扩展 + KDF |
| `algorithms` | `["AES-256-GCM","AES-256-CBC","ChaCha20-Poly1305"]` | 实际可用子集 |
| `kdfs` | `["argon2id","pbkdf2"]` | Argon2id 需 `ext-sodium`；PBKDF2 恒可用 |

等级（SDK-API.md §7）：
- **L1 解析**：open/codex/structure/chapters/readChapter/listFiles/verifyIntegrity
- **L2 验签**：+ verifySignatures（Ed25519 双层）
- **L3 解密**：+ decryptWithKey / decryptWithPassphrase

---

## 运行测试

需要 `testdata/`（已随 SDK 自带）。

PHPUnit：

```bash
composer install
vendor/bin/phpunit
```

或无需 PHPUnit 的独立运行器：

```bash
php tests/run.php
```

测试覆盖 SDK-API.md §8 的 T1–T10，断言取自 `testdata/expected.json`。
未达对应能力等级的用例会被跳过并打印原因（诚实声明）。

---

## Limitations（已知限制 / 实现取舍）

1. **纯 PHP BLAKE3**：为保证零原生扩展即可完成完整性校验，BLAKE3 用纯 PHP 实现
   （正确性已对照官方 `blake3` 参考库逐尺寸验证，包括多 chunk）。代价是大文件哈希较慢；
   阅读器场景（章节、MANIFEST、ZIP 区段）完全够用。

2. **纯 PHP Argon2id**：`ext-sodium` 的 `sodium_crypto_pwhash` 把 Argon2id 的并行度
   **硬编码为 1**，无法复现 UCX 默认的 `p=4`；`password_hash(PASSWORD_ARGON2ID)`
   则不允许指定 salt、且只返回编码串，不能当 KDF。因此 Argon2id 采用纯 PHP 实现
   （RFC 9106），并复用 `ext-sodium` 的 BLAKE2b 作为底层 H/H′。
   - 该实现已对照 **RFC 9106 官方测试向量** 与真实夹具 `plain-pass.ucxe` 验证通过。
   - **性能**：纯 PHP + m=64 MiB 的 Argon2id 单次派生较慢（可能数秒到数十秒，视机器而定）。
     若你的运行环境只需 PBKDF2 口令夹具，则用 PHP 内置 `hash_pbkdf2`，无此开销。
   - 若运行环境**无 `ext-sodium`**，Argon2id 口令解密不可用，调用抛 `UnsupportedException`
     （PBKDF2 口令仍可用）。

3. **自带最小 ZIP / DER 解析器**：为自包含（不强依赖 `ext-zip` / phpseclib），SDK 内置
   一个仅覆盖 UCX 所需特性的 ZIP 读取器（STORED/DEFLATE、标准非 ZIP64 EOCD/CD）与一个
   最小 DER/X.509 解析器（仅取 Ed25519 SPKI、validity、CN）。不做 X.509 路径校验
   （与参考验证器一致：信任内嵌公钥，信任策略交由应用层）。

4. **NFC 归一化**：非 ASCII 口令的 NFC 归一化需要 `ext-intl`。纯 ASCII 口令无需归一化，
   始终可用。缺 `ext-intl` 且口令含非 ASCII 组合字符时抛 `UnsupportedException`，
   绝不静默用错误字节派生密钥。

5. **签名算法**：仅实现 Ed25519（两层），与参考实现一致；文档中提及的 RSA/ECDSA 未实现。

6. **64 位平台**：本 SDK 假定 64 位 PHP（`PHP_INT_SIZE === 8`）。32 位 PHP 上 `unpack('P')`
   等 64 位整数操作不可用，UCXE 的 u64 长度字段与 Argon2 的 64 位运算将不正确。

---

## 版本号说明 (Versioning)

本 SDK 采用 `X.Y.Z` 版本号（见项目 ADR-012）：
- **`X.Y`**（前两位）= 所支持的 **UCX 标准版本**（major.minor）。**前两位相同 ⇒ 支持同一 UCX 标准、对外 API 相同**。
- **`Z`**（末位）= 本 SDK 自身的补丁号（修 bug、不改对外 API）。

当前版本 **0.4.0** 对应 UCX 标准 **0.4.x**。当 UCX 标准升级到下一个 minor（如 0.5）时会有新的 SDK 线（0.5.x），
而旧标准线（0.4.x）**持续发布补丁、不被废弃**（类似 Python 对多个版本系列并行维护）。
