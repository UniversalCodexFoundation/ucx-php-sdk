<?php

/**
 * Unicodex UCX SDK — StructureNode（结构节点）模型（SDK-API.md §3 / UCX-FORMAT §4.2）
 *
 * 递归节点：leaf 有 file 无 children；container 有 children 无 file。
 * JSON key "type" 对应字段 type（参考实现 Rust 字段名 node_type）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

use Unicodex\Ucx\Exception\ParseException;

/** 结构树中的一个节点（叶子或容器）。 */
final class StructureNode
{
    /**
     * @param StructureNode[]|null     $children   container 的子节点
     * @param array<string,mixed>|null $encryption 仅 leaf 有意义；见 UCX-FORMAT §4.2
     */
    public function __construct(
        public readonly string $title,
        public readonly ?string $file = null,
        public readonly ?array $children = null,
        public readonly ?string $type = null,
        public readonly ?string $id = null,
        public readonly ?string $name = null,
        public readonly ?string $style = null,
        public readonly ?array $encryption = null,
    ) {
    }

    /** 是否为叶子（有 file，无 children）。 */
    public function isLeaf(): bool
    {
        return $this->file !== null && $this->children === null;
    }

    /**
     * 从解码 map 构建节点（递归）。
     *
     * @param array<string,mixed> $j
     * @throws ParseException 缺少必填 title
     */
    public static function fromArray(array $j): self
    {
        if (!isset($j['title']) || !is_string($j['title'])) {
            throw new ParseException('struct.json: node missing required "title"');
        }
        $children = null;
        if (isset($j['children']) && is_array($j['children'])) {
            $children = [];
            foreach ($j['children'] as $child) {
                if (is_array($child)) {
                    $children[] = self::fromArray($child);
                }
            }
        }
        return new self(
            $j['title'],
            isset($j['file']) && is_string($j['file']) ? $j['file'] : null,
            $children,
            isset($j['type']) && is_string($j['type']) ? $j['type'] : null,
            isset($j['id']) && is_string($j['id']) ? $j['id'] : null,
            isset($j['name']) && is_string($j['name']) ? $j['name'] : null,
            isset($j['style']) && is_string($j['style']) ? $j['style'] : null,
            isset($j['encryption']) && is_array($j['encryption']) ? $j['encryption'] : null,
        );
    }
}
