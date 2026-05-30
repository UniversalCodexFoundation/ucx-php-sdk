<?php

/**
 * Unicodex UCX SDK — MANIFEST 单条目模型（SDK-API.md §3）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** MANIFEST.MF 中的一条 per-file 记录。 */
final class ManifestEntry
{
    public function __construct(
        /** 归档相对路径。 */
        public readonly string $name,
        /** 存储（密文，若加密）字节数。 */
        public readonly int $size,
        /** Base64-standard(padded) 的原始哈希（NOT hex）。 */
        public readonly string $digest,
        /** 是否为加密条目（默认 false）。 */
        public readonly bool $encrypted = false,
        /** 仅加密条目存在：明文字节数。 */
        public readonly ?int $originalSize = null,
    ) {
    }
}
