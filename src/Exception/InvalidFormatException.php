<?php

/**
 * Unicodex UCX SDK — InvalidFormat 错误（SDK-API.md §5）
 *
 * 触发条件：非 ZIP、mimetype 不符、UCX MAJOR>1、UCXE magic/version 非法。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Exception;

/** 归档/容器格式非法（不是合法的 .ucx 或 UCXE）。 */
final class InvalidFormatException extends UcxException
{
}
