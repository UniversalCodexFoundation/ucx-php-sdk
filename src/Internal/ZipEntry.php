<?php

/**
 * Unicodex UCX SDK — ZIP 条目元数据（来自 Central Directory）
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

/** 单个 ZIP 条目的元数据。 */
final class ZipEntry
{
    public function __construct(
        /** 条目名（归档相对路径，UTF-8）。 */
        public readonly string $name,
        /** 压缩方法：0=STORED，8=DEFLATE。 */
        public readonly int $method,
        /** 压缩后字节数。 */
        public readonly int $compressedSize,
        /** 解压后字节数。 */
        public readonly int $uncompressedSize,
        /** Local File Header 在文件中的绝对偏移。 */
        public readonly int $localHeaderOffset,
    ) {
    }
}
