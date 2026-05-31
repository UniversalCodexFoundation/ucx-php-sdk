<?php

/**
 * Unicodex UCX SDK -- Rights model (SDK-API.md section 3)
 *
 * [P2 conformance] Typed model for the codex.json "rights" field.
 * If the original JSON value is a plain string, it is treated as "license".
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** Rights object: structured rights/license information. */
final class Rights
{
    public function __construct(
        /** License identifier or text. */
        public readonly ?string $license = null,
        /** Copyright statement. */
        public readonly ?string $copyright = null,
        /** Rights holder. */
        public readonly ?string $holder = null,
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
            return new self(license: $value, raw: ['license' => $value]);
        }
        return new self(
            license: isset($value['license']) && is_string($value['license']) ? $value['license'] : null,
            copyright: isset($value['copyright']) && is_string($value['copyright']) ? $value['copyright'] : null,
            holder: isset($value['holder']) && is_string($value['holder']) ? $value['holder'] : null,
            raw: $value,
        );
    }
}
