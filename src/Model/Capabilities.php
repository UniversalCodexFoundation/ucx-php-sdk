<?php

/**
 * Unicodex UCX SDK — 能力声明（SDK-API.md §7）
 *
 * 由 capabilities() 返回，如实声明本 SDK 在「当前运行环境」下达到的等级。
 * 注意：部分能力依赖运行期扩展（ext-sodium / ext-openssl），因此 capabilities()
 * 会动态探测扩展是否可用——这正是「诚实声明」的体现。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Model;

/** 能力布尔集 + 支持的算法/KDF 列表。 */
final class Capabilities
{
    /**
     * @param string[] $algorithms 实际支持的对称算法子集
     * @param string[] $kdfs       实际支持的 KDF 子集
     */
    public function __construct(
        /** 恒 true：解析始终可用（含纯 PHP BLAKE3 完整性）。 */
        public readonly bool $parse,
        /** BLAKE3 完整性可用（恒 true，纯 PHP 实现）。 */
        public readonly bool $integrity,
        public readonly bool $verifySignatures,
        public readonly bool $decryptDirectKey,
        public readonly bool $decryptPassphrase,
        public readonly array $algorithms,
        public readonly array $kdfs,
    ) {
    }

    /**
     * 转为关联数组，便于 JSON 序列化 / 测试断言。
     *
     * @return array<string,mixed>
     */
    public function toArray(): array
    {
        return [
            'parse' => $this->parse,
            'integrity' => $this->integrity,
            'verifySignatures' => $this->verifySignatures,
            'decryptDirectKey' => $this->decryptDirectKey,
            'decryptPassphrase' => $this->decryptPassphrase,
            'algorithms' => $this->algorithms,
            'kdfs' => $this->kdfs,
        ];
    }
}
