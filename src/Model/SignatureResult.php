<?php

/**
 * Unicodex UCX SDK — 签名验证结果（SDK-API.md §3 / §4.5）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 双层签名验证的聚合结果。 */
final class SignatureResult
{
    /**
     * @param Signer[] $signers 各签名者明细
     */
    public function __construct(
        public readonly SignatureStatus $status,
        public readonly bool $layer1Present,
        public readonly bool $layer1Valid,
        public readonly bool $layer2Present,
        public readonly bool $layer2Valid,
        public readonly array $signers,
    ) {
    }
}
