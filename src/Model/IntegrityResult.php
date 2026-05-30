<?php

/**
 * Unicodex UCX SDK — 完整性校验结果（SDK-API.md §3 / §4.4）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 整个归档的完整性校验结果。 */
final class IntegrityResult
{
    /**
     * @param IntegrityEntry[] $entries 逐条目结果
     */
    public function __construct(
        /** 所有条目均通过时为 true。 */
        public readonly bool $valid,
        public readonly array $entries,
    ) {
    }
}
