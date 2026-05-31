<?php

/**
 * Unicodex UCX SDK — 量化常量（Quantified constants）
 *
 * 本文件集中暴露 SDK-API.md §6 规定的所有同名常量。数值均取自 UCX-FORMAT.md
 * 的 Appendix A（已对照参考 Rust 实现源码逐行核验）。
 *
 * 命名规范：PHP 常量使用 SCREAMING_SNAKE（见 SDK-API.md §2 命名映射表）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx;

/**
 * 所有 UCX/UCXE 协议常量的载体类。
 *
 * 该类不可实例化，仅作为常量命名空间使用。每个常量都直接对应
 * UCX-FORMAT.md 中的一个字节级事实，注释里标注了来源章节，方便人类与 LLM 追溯。
 */
final class Constants
{
    /** 禁止实例化：本类只是常量集合。 */
    private function __construct()
    {
    }

    // ------------------------------------------------------------------
    // 容器识别（Container detection）—— UCX-FORMAT §1 / §2
    // ------------------------------------------------------------------

    /**
     * mimetype 字符串：必须是 ZIP 第一个条目、STORED、无尾随换行（28 字节）。
     * 来源：ucx-build/src/archive.rs:28。
     */
    public const MIMETYPE = 'application/vnd.unicodex+zip';

    /**
     * ZIP 本地文件头魔数 "PK\x03\x04"，必须位于文件 offset 0。
     * 来源：ucx-parse/src/lib.rs:37。
     *
     * @var int[] 4 个字节值
     */
    public const ZIP_MAGIC = [0x50, 0x4B, 0x03, 0x04];

    /**
     * UCXE 加密容器魔数 "UCXE"，位于被加密条目的前 4 字节。
     * 来源：ucx-crypto/src/lib.rs:80。
     *
     * @var int[] 4 个字节值
     */
    public const UCXE_MAGIC = [0x55, 0x43, 0x58, 0x45];

    /**
     * UCXE 容器格式版本。解析器拒绝其它值。
     * 来源：ucx-crypto/src/lib.rs:84。
     */
    public const UCXE_FORMAT_VERSION = 0x01;

    /**
     * 支持的 UCX 主版本号上限。解析器拒绝 MAJOR > 1 的归档。
     * 来源：ucx-parse/src/lib.rs:50,604-627。
     */
    public const SUPPORTED_UCX_MAJOR = 1;

    // ------------------------------------------------------------------
    // 对称算法 ID（UCXE 头部第 6 字节）—— UCX-FORMAT §7.3
    // ------------------------------------------------------------------

    /** AES-256-GCM：nonce 12 字节，tag 16 字节。 */
    public const ALGO_AES_256_GCM = 0x01;

    /** AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）：iv 16 字节，mac 32 字节。 */
    public const ALGO_AES_256_CBC = 0x02;

    /** ChaCha20-Poly1305：nonce 12 字节，tag 16 字节。 */
    public const ALGO_CHACHA20_POLY1305 = 0x03;

    // ------------------------------------------------------------------
    // KDF ID（UCXE 头部第 7 字节）—— UCX-FORMAT §7.4
    // ------------------------------------------------------------------

    /** 无 KDF：32 字节密钥直接给出，无参数块。 */
    public const KDF_NONE = 0x00;

    /** Argon2id：参数块 12 字节 = mem_kib:u32 ‖ time:u32 ‖ par:u32（LE）。 */
    public const KDF_ARGON2ID = 0x01;

    /** PBKDF2-HMAC-SHA256：参数块 4 字节 = iterations:u32（LE）。 */
    public const KDF_PBKDF2_HMAC_SHA256 = 0x02;

    // ------------------------------------------------------------------
    // 长度常量 —— UCX-FORMAT Appendix A
    // ------------------------------------------------------------------

    /** AEAD（GCM / ChaCha20）nonce 长度。 */
    public const AEAD_NONCE_LEN = 12;

    /** AES-CBC IV 长度。 */
    public const CBC_IV_LEN = 16;

    /** AES-256-GCM 认证标签长度。 */
    public const GCM_TAG_LEN = 16;

    /** ChaCha20-Poly1305 认证标签长度。 */
    public const CHACHA_TAG_LEN = 16;

    /** AES-CBC 的 HMAC-SHA256 标签长度。 */
    public const CBC_MAC_LEN = 32;

    /** 解密路径要求 salt 恰好 16 字节。 */
    public const SALT_LEN = 16;

    // ------------------------------------------------------------------
    // KDF 默认参数与边界 —— UCX-FORMAT §8
    // ------------------------------------------------------------------

    /** Argon2 版本号 0x13（v19）。 */
    public const ARGON2_VERSION = 0x13;

    /** Argon2id 默认内存成本（KiB）= 64 MiB。 */
    public const ARGON2_DEFAULT_MEM_KIB = 65536;

    /** Argon2id 默认时间成本（迭代次数）。 */
    public const ARGON2_DEFAULT_TIME = 3;

    /** Argon2id 默认并行度。 */
    public const ARGON2_DEFAULT_PARALLELISM = 4;

    /** Argon2id 内存成本下界（KiB）。 */
    public const ARGON2_MIN_MEM_KIB = 19456;

    /** Argon2id 内存成本上界（KiB）。 */
    public const ARGON2_MAX_MEM_KIB = 4194304;

    /** Argon2id 时间成本下界。 */
    public const ARGON2_MIN_TIME = 2;

    /** Argon2id 时间成本上界。 */
    public const ARGON2_MAX_TIME = 100;

    /** Argon2id 并行度下界。 */
    public const ARGON2_MIN_PARALLELISM = 1;

    /**
     * Argon2id 并行度上界（uint8 上限）。
     * Argon2 参考 C 实现使用 uint8 存储 parallelism，超过 255 会导致输出错误。
     */
    public const ARGON2_MAX_PARALLELISM = 255;

    /** PBKDF2-HMAC-SHA256 默认迭代次数。 */
    public const PBKDF2_DEFAULT_ITERS = 600000;

    /** PBKDF2 迭代次数下界。 */
    public const PBKDF2_MIN_ITERS = 100000;

    /** PBKDF2 迭代次数上界。 */
    public const PBKDF2_MAX_ITERS = 10000000;

    // ------------------------------------------------------------------
    // 分块加密（大文件）—— UCX-FORMAT §7.7
    // ------------------------------------------------------------------

    /** 分块阈值：明文 > 64 MiB（严格大于）才分块。 */
    public const CHUNK_THRESHOLD = 67108864;

    /** 单块大小 1 MiB。 */
    public const CHUNK_SIZE = 1048576;

    // ------------------------------------------------------------------
    // 签名 —— UCX-FORMAT §6
    // ------------------------------------------------------------------

    /** 签名算法 ID：0x0001 = Ed25519 + BLAKE3（两层通用）。 */
    public const SIG_ALGO_ED25519_BLAKE3 = 0x0001;

    /** Ed25519 签名长度。 */
    public const ED25519_SIG_LEN = 64;

    /** Ed25519 公钥长度。 */
    public const ED25519_PUBKEY_LEN = 32;

    /** Ed25519 在 X.509 SubjectPublicKeyInfo 中的算法 OID。 */
    public const ED25519_SPKI_OID = '1.3.101.112';

    /** Layer 2 签名块魔数（16 字节，含尾随 NUL）。 */
    public const L2_BLOCK_MAGIC = "UCX Sig Block 1\0";

    /** Layer 2 键值对 ID（PAIR_ID_UCX_SIG_V1）。 */
    public const L2_PAIR_ID = 0x55435801;

    /** Layer 2 分块摘要前缀字节。 */
    public const L2_CHUNK_PREFIX = 0xA5;

    /** Layer 2 顶层摘要前缀字节。 */
    public const L2_TOP_PREFIX = 0x5A;

    // ------------------------------------------------------------------
    // 标准归档路径 —— UCX-FORMAT §2.2
    // ------------------------------------------------------------------

    /** mimetype 条目路径。 */
    public const PATH_MIMETYPE = 'mimetype';

    /** MANIFEST.MF 条目路径。 */
    public const PATH_MANIFEST = 'META-INF/MANIFEST.MF';

    /** 工作元数据条目路径。 */
    public const PATH_CODEX = 'metadata/codex.json';

    /** 内容结构树条目路径。 */
    public const PATH_STRUCT = 'content/struct.json';
}
