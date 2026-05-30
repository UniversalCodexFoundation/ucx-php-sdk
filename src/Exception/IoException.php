<?php

/**
 * Unicodex UCX SDK — IoError 错误（SDK-API.md §5）
 *
 * 触发条件：文件读写失败。I/O 错误允许透传具体原因（不属于安全敏感信息）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Exception;

/** 文件读写失败。 */
final class IoException extends UcxException
{
}
