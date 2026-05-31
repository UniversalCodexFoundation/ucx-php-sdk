<?php

/**
 * Unicodex UCX SDK -- FileVersion model (SDK-API.md section 3)
 *
 * [P2 conformance] Typed model for the codex.json "file_version" field.
 * If the original JSON value is a plain string, it is treated as "version".
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** FileVersion object: version/revision/timestamp of this file. */
final class FileVersion
{
    public function __construct(
        /** Version string (e.g. "1.0.0"). */
        public readonly ?string $version = null,
        /** Revision number or identifier. */
        public readonly ?string $revision = null,
        /** Timestamp of this version. */
        public readonly ?string $timestamp = null,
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
            return new self(version: $value, raw: ['version' => $value]);
        }
        return new self(
            version: isset($value['version']) && is_string($value['version']) ? $value['version'] : null,
            revision: isset($value['revision']) && is_string($value['revision']) ? $value['revision'] : null,
            timestamp: isset($value['timestamp']) && is_string($value['timestamp']) ? $value['timestamp'] : null,
            raw: $value,
        );
    }
}
