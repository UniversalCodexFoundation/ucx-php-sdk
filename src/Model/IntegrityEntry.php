<?php

/**
 * Unicodex UCX SDK — 单条目完整性结果（SDK-API.md §3）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 单条目的完整性校验结果。 */
final class IntegrityEntry
{
    public function __construct(
        public readonly string $name,
        /** manifest 中记录的期望摘要（Base64）。 */
        public readonly string $expected,
        /** 实际重算得到的摘要（Base64）。 */
        public readonly string $actual,
        public readonly bool $valid,
    ) {
    }
}
