<?php

/**
 * Unicodex UCX SDK — NotFound 错误（SDK-API.md §5）
 *
 * 触发条件：请求的条目/章节在归档中不存在。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Exception;

/** 请求的归档条目或章节不存在。 */
final class NotFoundException extends UcxException
{
}
