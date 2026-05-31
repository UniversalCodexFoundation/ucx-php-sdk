<?php

/**
 * Unicodex UCX SDK -- Dates model (SDK-API.md section 3)
 *
 * [P2 conformance] Typed model for the codex.json "dates" field.
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** Dates object: publication/modification/creation timestamps. */
final class Dates
{
    public function __construct(
        /** Publication date (ISO 8601 string). */
        public readonly ?string $published = null,
        /** Last modification date. */
        public readonly ?string $modified = null,
        /** Creation date. */
        public readonly ?string $created = null,
        /** Raw source data for forward compatibility. */
        public readonly array $raw = [],
    ) {
    }

    /**
     * Build from the raw codex.json "dates" value.
     *
     * @param array<string,mixed>|null $value
     */
    public static function fromRaw(array|null $value): ?self
    {
        if ($value === null) {
            return null;
        }
        return new self(
            published: isset($value['published']) && is_string($value['published']) ? $value['published'] : null,
            modified: isset($value['modified']) && is_string($value['modified']) ? $value['modified'] : null,
            created: isset($value['created']) && is_string($value['created']) ? $value['created'] : null,
            raw: $value,
        );
    }
}
