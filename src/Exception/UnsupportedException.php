<?php

/**
 * Unicodex UCX SDK — Unsupported 错误（SDK-API.md §5 / §7）
 *
 * 触发条件：该 SDK 未实现（或运行环境缺少扩展导致无法实现）的算法/KDF/能力。
 * 例如运行环境缺 ext-sodium 时调用 verifySignatures() 会抛出本异常，
 * 而不是静默返回错误数据（对齐「诚实声明」原则）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Exception;

/** 请求的能力在本 SDK / 当前运行环境中不可用。 */
final class UnsupportedException extends UcxException
{
}
