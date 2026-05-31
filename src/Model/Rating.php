<?php

/**
 * Unicodex UCX SDK -- Rating model (SDK-API.md section 3)
 *
 * [P2 conformance] Typed model for the codex.json "rating" field.
 * If the original JSON value is a plain string, it is treated as "value".
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** Rating object: content rating with optional system identifier. */
final class Rating
{
    public function __construct(
        /** Rating system (e.g. "MPAA", "PEGI"). */
        public readonly ?string $system = null,
        /** Rating value (e.g. "PG-13", "18"). */
        public readonly ?string $value = null,
        /** Raw source data for forward compatibility. */
        public readonly array $raw = [],
    ) {
    }

    /**
     * Build from the raw codex.json value (string or associative array).
     *
     * @param string|array<string,mixed>|null $value
     */
    public static function fromRaw(string|array|null $value): ?self
    {
        if ($value === null) {
            return null;
        }
        if (is_string($value)) {
            return new self(value: $value, raw: ['value' => $value]);
        }
        return new self(
            system: isset($value['system']) && is_string($value['system']) ? $value['system'] : null,
            value: isset($value['value']) && is_string($value['value']) ? $value['value'] : null,
            raw: $value,
        );
    }
}
