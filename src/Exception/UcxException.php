<?php

/**
 * Unicodex UCX SDK — 错误模型基类（Error model base）
 *
 * SDK-API.md §5 定义了 6 个统一错误类别。PHP 习惯用异常类层级表达，
 * 因此所有 SDK 异常都继承自本基类 {@see UcxException}，便于调用方用
 * 单一 catch 捕获 SDK 抛出的全部错误。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Exception;

/**
 * 所有 Unicodex UCX SDK 异常的公共基类。
 *
 * 调用方可以 `catch (UcxException $e)` 一次性捕获 SDK 抛出的任意错误，
 * 也可以分别捕获更具体的子类（见同目录其它异常类）。
 */
class UcxException extends \RuntimeException
{
}
