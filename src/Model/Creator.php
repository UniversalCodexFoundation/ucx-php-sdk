<?php

/**
 * Unicodex UCX SDK — Creator（作者/贡献者）模型（SDK-API.md §3）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 作者/贡献者。 */
final class Creator
{
    public function __construct(
        public readonly string $name,
        public readonly string $role,
        public readonly ?string $signatureRef = null,
    ) {
    }
}
