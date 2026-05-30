<?php

/**
 * Unicodex UCX SDK — 签名状态枚举（SDK-API.md §3）
 *
 * 命名说明：契约枚举名为 VERIFIED（对应 UCX-FORMAT 中 Rust 的 Valid）。
 * 这里采用契约的 §3 枚举值名：UNSIGNED / VERIFIED / VALID_WITH_WARNINGS / INVALID。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 双层签名验证的总状态。判定见 UCX-FORMAT §6 状态表。 */
enum SignatureStatus: string
{
    /** 两层都不存在。 */
    case UNSIGNED = 'UNSIGNED';

    /** 两层都存在且都有效（完整可信）。 */
    case VERIFIED = 'VERIFIED';

    /** 仅一层存在且有效（覆盖不完整，警告）。 */
    case VALID_WITH_WARNINGS = 'VALID_WITH_WARNINGS';

    /** 存在但校验失败。 */
    case INVALID = 'INVALID';
}
