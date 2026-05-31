<?php

/**
 * Unicodex UCX SDK — Series（系列）模型（SDK-API.md §3）
 *
 * MIT
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 系列信息。 */
final class Series
{
    public function __construct(
        public readonly string $name,
        public readonly ?int $index = null,
        public readonly ?int $total = null,
    ) {
    }
}
