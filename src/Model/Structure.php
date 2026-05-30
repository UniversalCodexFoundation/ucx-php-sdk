<?php

/**
 * Unicodex UCX SDK — Structure（内容结构树）模型（SDK-API.md §3 / UCX-FORMAT §4.2）
 *
 * 来自 content/struct.json。根含 version 与 structure[]（顶层节点）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

use Unicodex\Ucx\Exception\ParseException;

/** 解析后的 content/struct.json。 */
final class Structure
{
    /**
     * @param StructureNode[]     $nodes 顶层节点
     * @param array<string,mixed> $raw   原始已解析 JSON
     */
    public function __construct(
        public readonly string $schemaVersion,
        public readonly array $nodes,
        public readonly array $raw,
    ) {
    }

    /**
     * 从 struct.json 的解码 map 构建。
     *
     * @param array<string,mixed> $j
     * @throws ParseException 缺少必填字段
     */
    public static function fromArray(array $j): self
    {
        if (!isset($j['version']) || !is_string($j['version'])) {
            throw new ParseException('struct.json: missing required "version"');
        }
        $structRaw = $j['structure'] ?? null;
        if (!is_array($structRaw)) {
            throw new ParseException('struct.json: missing required "structure" array');
        }
        $nodes = [];
        foreach ($structRaw as $node) {
            if (is_array($node)) {
                $nodes[] = StructureNode::fromArray($node);
            }
        }
        return new self($j['version'], $nodes, $j);
    }
}
