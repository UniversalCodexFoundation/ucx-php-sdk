<?php

/**
 * Unicodex UCX SDK -- Description (description) model (SDK-API.md section 3)
 *
 * [P2 conformance] Typed model for the codex.json "description" field.
 * If the original JSON value is a plain string, it is treated as "main".
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** Description object: structured description with optional fields. */
final class Description
{
    public function __construct(
        /** Main description text. */
        public readonly ?string $main = null,
        /** Short description. */
        public readonly ?string $short = null,
        /** Long description. */
        public readonly ?string $long = null,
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
            // Backward-compatible: plain string treated as "main".
            return new self(main: $value, raw: ['main' => $value]);
        }
        return new self(
            main: isset($value['main']) && is_string($value['main']) ? $value['main'] : null,
            short: isset($value['short']) && is_string($value['short']) ? $value['short'] : null,
            long: isset($value['long']) && is_string($value['long']) ? $value['long'] : null,
            raw: $value,
        );
    }
}
