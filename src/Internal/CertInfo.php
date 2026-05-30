<?php

/**
 * Unicodex UCX SDK — 证书要素（验签所需的最小子集）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

/** 从 X.509 证书解析出的验签要素。 */
final class CertInfo
{
    public function __construct(
        /** 32 字节原始 Ed25519 公钥。 */
        public readonly string $ed25519PublicKey,
        /** Subject CN（可能为 null）。 */
        public readonly ?string $subjectCn,
        /** Issuer CN（可能为 null）。 */
        public readonly ?string $issuerCn,
        /** notBefore（Unix 时间戳）。 */
        public readonly int $notBefore,
        /** notAfter（Unix 时间戳）。 */
        public readonly int $notAfter,
    ) {
    }

    /** self-signed 判定：subject CN == issuer CN。 */
    public function isSelfSigned(): bool
    {
        return $this->subjectCn !== null && $this->subjectCn === $this->issuerCn;
    }
}
