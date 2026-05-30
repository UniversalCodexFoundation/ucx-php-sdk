<?php

/**
 * Unicodex UCX SDK — Title（标题）模型（SDK-API.md §3）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 标题对象。 */
final class Title
{
    public function __construct(
        public readonly string $main,
        public readonly ?string $subtitle = null,
        public readonly ?string $original = null,
        public readonly ?string $short = null,
    ) {
    }
}
