<?php

/**
 * Unicodex UCX SDK — DER TLV（Tag-Length-Value）描述
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

/** 单个 DER TLV。 */
final class DerTlv
{
    public function __construct(
        /** 标签字节（含 class/constructed/number）。 */
        public readonly int $tag,
        /** value 在原缓冲中的起始偏移。 */
        public readonly int $valueStart,
        /** value 长度。 */
        public readonly int $valueLength,
        /** 整个 TLV（含头）在原缓冲中的结束偏移（下一个 TLV 起点）。 */
        public readonly int $end,
    ) {
    }
}
