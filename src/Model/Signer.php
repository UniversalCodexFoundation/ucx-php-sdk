<?php

/**
 * Unicodex UCX SDK — 签名者信息（SDK-API.md §3）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 单个签名者的验证信息。 */
final class Signer
{
    public function __construct(
        /** 来自 META-INF/signatures/{SIGNER}.SF 的文件名 stem。 */
        public readonly string $signerId,
        /** 证书 Subject CN。 */
        public readonly ?string $subjectCn = null,
        /** lowercase-hex BLAKE3(cert_der)，64 hex。 */
        public readonly ?string $fingerprint = null,
        /** "self-signed" | "ca-issued"。 */
        public readonly ?string $certType = null,
        public readonly bool $layer1Valid = false,
        public readonly bool $layer2Valid = false,
    ) {
    }
}
