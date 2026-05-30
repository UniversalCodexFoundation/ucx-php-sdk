<?php

/**
 * Unicodex UCX SDK — ParseError 错误（SDK-API.md §5）
 *
 * 触发条件：JSON / MANIFEST 解析失败。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Exception;

/** MANIFEST.MF 或 JSON（codex/struct）解析失败。 */
final class ParseException extends UcxException
{
}
