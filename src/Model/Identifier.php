<?php

/**
 * Unicodex UCX SDK — Identifier（标识符）模型（SDK-API.md §3）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 标识符对象。 */
final class Identifier
{
    /**
     * @param array<string,string>|null $custom
     */
    public function __construct(
        public readonly string $ucxId,
        public readonly ?string $isbn = null,
        public readonly ?string $issn = null,
        public readonly ?string $doi = null,
        public readonly ?array $custom = null,
    ) {
    }
}
