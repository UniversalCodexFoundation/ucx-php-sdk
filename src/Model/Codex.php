<?php

/**
 * Unicodex UCX SDK — Codex（工作元数据）模型（SDK-API.md §3 / UCX-FORMAT §4.1）
 *
 * 来自 metadata/codex.json。宽松解析：未知字段忽略，缺失可选字段为 null。
 * 完整原始 JSON 保存在 $raw 以便前向兼容。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

use Unicodex\Ucx\Exception\ParseException;

/** 工作元数据。可选字段缺失时为 null。 */
final class Codex
{
    /**
     * [P2 conformance] 添加 Description, Rights, Dates, Rating, FileVersion 类型化字段，
     * 取代之前仅存在于 raw 数组的无类型数据。
     *
     * @param Creator[]                 $creators >= 1
     * @param string[]|null             $genre
     * @param string[]|null             $tags
     * @param array<string,mixed>       $raw      原始已解析 JSON
     */
    public function __construct(
        public readonly string $ucxId,
        public readonly Title $title,
        public readonly array $creators,
        public readonly string $language,
        public readonly Identifier $identifier,
        public readonly string $schemaVersion,
        public readonly array $raw,
        public readonly ?Series $series = null,
        public readonly ?Publisher $publisher = null,
        public readonly ?array $genre = null,
        public readonly ?array $tags = null,
        public readonly ?string $status = null,
        public readonly ?int $wordCount = null,
        public readonly ?string $cover = null,
        public readonly ?Description $description = null,
        public readonly ?Rights $rights = null,
        public readonly ?Dates $dates = null,
        public readonly ?Rating $rating = null,
        public readonly ?FileVersion $fileVersion = null,
    ) {
    }

    /**
     * 从 codex.json 的解码 map 构建。
     *
     * @param array<string,mixed> $j
     * @throws ParseException 缺少必填字段
     */
    public static function fromArray(array $j): self
    {
        $schemaVersion = self::reqString($j, 'version');

        // identifier（必填，内含 ucx_id 必填）
        $idObj = $j['identifier'] ?? null;
        if (!is_array($idObj)) {
            throw new ParseException('codex.json: missing identifier');
        }
        $ucxId = self::reqString($idObj, 'ucx_id');
        $identifier = new Identifier(
            $ucxId,
            self::optString($idObj, 'isbn'),
            self::optString($idObj, 'issn'),
            self::optString($idObj, 'doi'),
            isset($idObj['custom']) && is_array($idObj['custom']) ? self::stringMap($idObj['custom']) : null,
        );

        // title（必填，内含 main 必填）
        $titleObj = $j['title'] ?? null;
        if (!is_array($titleObj)) {
            throw new ParseException('codex.json: missing title');
        }
        $title = new Title(
            self::reqString($titleObj, 'main'),
            self::optString($titleObj, 'subtitle'),
            self::optString($titleObj, 'original'),
            self::optString($titleObj, 'short'),
        );

        // creators（必填，≥1）
        $creatorsRaw = $j['creators'] ?? null;
        if (!is_array($creatorsRaw) || count($creatorsRaw) === 0) {
            throw new ParseException('codex.json: creators must be a non-empty array');
        }
        $creators = [];
        foreach ($creatorsRaw as $c) {
            if (!is_array($c)) {
                continue;
            }
            $creators[] = new Creator(
                self::reqString($c, 'name'),
                self::reqString($c, 'role'),
                self::optString($c, 'signature_ref'),
            );
        }

        $language = self::reqString($j, 'language');

        // 可选对象
        $series = null;
        if (isset($j['series']) && is_array($j['series'])) {
            $series = new Series(
                self::reqString($j['series'], 'name'),
                isset($j['series']['index']) ? (int) $j['series']['index'] : null,
                isset($j['series']['total']) ? (int) $j['series']['total'] : null,
            );
        }
        $publisher = null;
        if (isset($j['publisher']) && is_array($j['publisher'])) {
            $publisher = new Publisher(
                self::reqString($j['publisher'], 'name'),
                self::optString($j['publisher'], 'imprint'),
                self::optString($j['publisher'], 'signature_ref'),
            );
        }

        $genre = isset($j['genre']) && is_array($j['genre']) ? array_values(array_map('strval', $j['genre'])) : null;
        $tags = isset($j['tags']) && is_array($j['tags']) ? array_values(array_map('strval', $j['tags'])) : null;
        $status = self::optString($j, 'status');
        $wordCount = isset($j['word_count']) ? (int) $j['word_count'] : null;
        $cover = self::optString($j, 'cover');

        // [P2 conformance] 解析类型化的可选嵌套对象。
        $description = Description::fromRaw($j['description'] ?? null);
        $rights = Rights::fromRaw($j['rights'] ?? null);
        $dates = isset($j['dates']) && is_array($j['dates']) ? Dates::fromRaw($j['dates']) : null;
        $rating = Rating::fromRaw($j['rating'] ?? null);
        $fileVersion = FileVersion::fromRaw($j['file_version'] ?? null);

        return new self(
            $ucxId,
            $title,
            $creators,
            $language,
            $identifier,
            $schemaVersion,
            $j,
            $series,
            $publisher,
            $genre,
            $tags,
            $status,
            $wordCount,
            $cover,
            $description,
            $rights,
            $dates,
            $rating,
            $fileVersion,
        );
    }

    /**
     * @param array<string,mixed> $a
     */
    private static function reqString(array $a, string $key): string
    {
        if (!isset($a[$key]) || !is_string($a[$key])) {
            throw new ParseException("codex.json: missing required string field '{$key}'");
        }
        return $a[$key];
    }

    /**
     * @param array<string,mixed> $a
     */
    private static function optString(array $a, string $key): ?string
    {
        return isset($a[$key]) && is_string($a[$key]) ? $a[$key] : null;
    }

    /**
     * @param array<mixed,mixed> $m
     * @return array<string,string>
     */
    private static function stringMap(array $m): array
    {
        $out = [];
        foreach ($m as $k => $v) {
            $out[(string) $k] = (string) $v;
        }
        return $out;
    }
}
