<?php

/**
 * Unicodex UCX SDK — Chapter（扁平化叶子）模型（SDK-API.md §3）
 *
 * chapters() 深度优先扁平化结构树后得到的叶子。path = "content/{file}"。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 扁平化后的章节叶子。 */
final class Chapter
{
    public function __construct(
        /** 章节标题。 */
        public readonly string $title,
        /** 相对 content/ 的路径，如 "chapter-001.md"。 */
        public readonly string $file,
        /** 归档内绝对路径 "content/{file}"。 */
        public readonly string $path,
    ) {
    }
}
