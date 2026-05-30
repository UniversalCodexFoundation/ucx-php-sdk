<?php

/**
 * Unicodex UCX SDK — DecryptionError 错误（SDK-API.md §5）
 *
 * 触发条件：任何解密失败（密钥错误、tag 校验失败、头部被篡改、KDF 参数越界、
 * 容器结构损坏等）。
 *
 * 关键安全要求（对齐参考实现 ucx-crypto/src/lib.rs:138-152）：
 *   本异常必须是「不透明」的——所有解密失败折叠为同一文案，
 *   不向调用方泄露具体失败原因，以防止解密预言机（padding/auth oracle）攻击。
 *
 * 因此本异常**不接受**自定义 message：构造时永远使用固定文案。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Exception;

/** 解密失败（不透明：统一文案，不泄露具体原因）。 */
final class DecryptionException extends UcxException
{
    /** 所有解密失败共用的固定、不透明文案。 */
    public const OPAQUE_MESSAGE = 'decryption failed';

    /**
     * 始终以固定文案构造，丢弃任何可能泄露细节的内部原因。
     *
     * 注意：不传递 $previous，避免通过异常链泄露底层原因。
     */
    public function __construct()
    {
        parent::__construct(self::OPAQUE_MESSAGE);
    }
}
