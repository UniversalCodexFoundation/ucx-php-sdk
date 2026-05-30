<?php

/**
 * Unicodex UCX SDK — Publisher（出版者）模型（SDK-API.md §3）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 出版者。 */
final class Publisher
{
    public function __construct(
        public readonly string $name,
        public readonly ?string $imprint = null,
        public readonly ?string $signatureRef = null,
    ) {
    }
}
