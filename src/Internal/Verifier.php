<?php

/**
 * Unicodex UCX SDK — 双层签名验证（UCX-FORMAT §6）
 *
 * Layer 1（JAR 风格 SF/EC，每签名者）：
 *   - 读 MANIFEST.MF，算 Base64(BLAKE3(manifest))，与 {SIGNER}.SF 的
 *     BLAKE3-Digest-Manifest 比对；
 *   - 解析 {SIGNER}.EC 自定义二进制 blob（algoId|sigLen|sig64|certLen|certDER），
 *     用证书 SPKI 中的 Ed25519 公钥对 .SF 原始字节验签；
 *   - 校验证书有效期窗口；
 *   - 若存在 {SIGNER}.cert.pem，要求其 DER 与 .EC 内嵌证书字节相等。
 *   Layer1 valid ⟺ 所有签名者都满足上述四项。
 *
 * Layer 2（APK-v2 风格 UCX 签名块）：
 *   - 在最后 local file 数据与 Central Directory 之间定位魔数块；
 *   - 重建「移除签名块后的原始 ZIP」并回填 EOCD 的 CD 偏移；
 *   - 用分块 BLAKE3（chunk 前缀 0xA5 / top 前缀 0x5A）重算 top_digest，
 *     与块内 signed_data.digest 比对；
 *   - 对 signed_data 字节用 Ed25519 公钥验签；校验证书有效期。
 *
 * 状态判定严格遵循 §6 状态表：两层都在→任一失败即 INVALID。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

use Unicodex\Ucx\Constants;
use Unicodex\Ucx\Exception\UnsupportedException;
use Unicodex\Ucx\Model\SignatureResult;
use Unicodex\Ucx\Model\SignatureStatus;
use Unicodex\Ucx\Model\Signer;

/** 双层签名验证器。 */
final class Verifier
{
    /**
     * 执行双层验证。
     *
     * @throws UnsupportedException 缺 ext-sodium（Ed25519）时
     */
    public static function verify(ZipReader $zip): SignatureResult
    {
        if (!Ed25519::isAvailable()) {
            throw new UnsupportedException('Signature verification requires ext-sodium (Ed25519)');
        }

        // 收集签名者信息（合并 L1 与 L2 的结果，按 signerId/fingerprint 关联）。
        /** @var array<string,array{subjectCn:?string,fingerprint:?string,certType:?string,l1:bool,l2:bool}> $signers */
        $signers = [];

        // ---- Layer 1 ----
        [$l1Present, $l1Valid, $l1Signers] = self::verifyLayer1($zip);
        foreach ($l1Signers as $sid => $info) {
            $signers[$sid] = [
                'subjectCn' => $info['subjectCn'],
                'fingerprint' => $info['fingerprint'],
                'certType' => $info['certType'],
                'l1' => $info['valid'],
                'l2' => false,
            ];
        }

        // ---- Layer 2 ----
        [$l2Present, $l2Valid, $l2Signers] = self::verifyLayer2($zip);
        foreach ($l2Signers as $info) {
            // 用 fingerprint 关联到已有 L1 签名者；否则作为独立条目。
            $matchedKey = null;
            foreach ($signers as $sid => $s) {
                if ($s['fingerprint'] !== null && $s['fingerprint'] === $info['fingerprint']) {
                    $matchedKey = $sid;
                    break;
                }
            }
            if ($matchedKey !== null) {
                $signers[$matchedKey]['l2'] = $info['valid'];
            } else {
                $key = $info['subjectCn'] ?? ('L2-' . substr((string) $info['fingerprint'], 0, 8));
                $signers[$key] = [
                    'subjectCn' => $info['subjectCn'],
                    'fingerprint' => $info['fingerprint'],
                    'certType' => $info['certType'],
                    'l1' => false,
                    'l2' => $info['valid'],
                ];
            }
        }

        // ---- 状态判定（§6 状态表）----
        $status = self::decideStatus($l1Present, $l1Valid, $l2Present, $l2Valid);

        $signerObjs = [];
        foreach ($signers as $sid => $s) {
            $signerObjs[] = new Signer(
                (string) $sid,
                $s['subjectCn'],
                $s['fingerprint'],
                $s['certType'],
                $s['l1'],
                $s['l2'],
            );
        }

        return new SignatureResult(
            $status,
            $l1Present,
            $l1Valid,
            $l2Present,
            $l2Valid,
            $signerObjs,
        );
    }

    /** §6 状态表实现。 */
    private static function decideStatus(bool $l1p, bool $l1v, bool $l2p, bool $l2v): SignatureStatus
    {
        if (!$l1p && !$l2p) {
            return SignatureStatus::UNSIGNED;
        }
        if ($l1p && $l2p) {
            // 两层都在：都有效→VERIFIED，否则 INVALID。
            return ($l1v && $l2v) ? SignatureStatus::VERIFIED : SignatureStatus::INVALID;
        }
        // 只有一层在。
        if ($l1p && !$l2p) {
            return $l1v ? SignatureStatus::VALID_WITH_WARNINGS : SignatureStatus::INVALID;
        }
        // 只有 L2 在。
        return $l2v ? SignatureStatus::VALID_WITH_WARNINGS : SignatureStatus::INVALID;
    }

    // ------------------------------------------------------------------
    // Layer 1
    // ------------------------------------------------------------------

    /**
     * @return array{0:bool,1:bool,2:array<string,array{subjectCn:?string,fingerprint:?string,certType:?string,valid:bool}>}
     *         [present, valid, signers]
     */
    private static function verifyLayer1(ZipReader $zip): array
    {
        // 找所有 META-INF/signatures/*.SF。
        $sfNames = [];
        foreach ($zip->names() as $name) {
            if (preg_match('#^META-INF/signatures/([^/]+)\.SF$#', $name, $m) === 1) {
                $sfNames[$m[1]] = $name;
            }
        }
        if (count($sfNames) === 0) {
            return [false, false, []];
        }
        if (!$zip->has(Constants::PATH_MANIFEST)) {
            return [true, false, []];
        }

        $manifest = $zip->read(Constants::PATH_MANIFEST);
        $manifestDigest = base64_encode(Blake3::hash($manifest));

        $allValid = true;
        $signers = [];

        foreach ($sfNames as $signerId => $sfName) {
            $valid = true;
            $subjectCn = null;
            $fingerprint = null;
            $certType = null;

            $sf = $zip->read($sfName);

            // 1) digest_matches：SF 的 BLAKE3-Digest-Manifest 与重算值比对。
            $sfDigest = self::extractSfField($sf, 'BLAKE3-Digest-Manifest');
            if ($sfDigest === null || !hash_equals($manifestDigest, $sfDigest)) {
                $valid = false;
            }

            // 2) 读 .EC 并验签。
            $ecName = "META-INF/signatures/{$signerId}.EC";
            if (!$zip->has($ecName)) {
                $valid = false;
            } else {
                $ec = $zip->read($ecName);
                $parsed = self::parseEcBlob($ec);
                if ($parsed === null) {
                    $valid = false;
                } else {
                    [$sig, $certDer] = $parsed;
                    $fingerprint = bin2hex(Blake3::hash($certDer));
                    try {
                        $cert = Der::parseCertificate($certDer);
                        $subjectCn = $cert->subjectCn;
                        $certType = $cert->isSelfSigned() ? 'self-signed' : 'ca-issued';

                        // Ed25519 验签（对 .SF 原始字节）。
                        if (!Ed25519::verify($sf, $sig, $cert->ed25519PublicKey)) {
                            $valid = false;
                        }
                        // 证书有效期窗口。
                        $now = time();
                        if ($now < $cert->notBefore || $now > $cert->notAfter) {
                            $valid = false;
                        }
                    } catch (\Throwable) {
                        $valid = false;
                    }

                    // 3) cert PEM 交叉校验（存在则必须字节相等）。
                    $pemName = "META-INF/certs/{$signerId}.cert.pem";
                    if ($zip->has($pemName)) {
                        try {
                            $pemDer = Der::pemToDer($zip->read($pemName), 'CERTIFICATE');
                            if (!hash_equals($certDer, $pemDer)) {
                                $valid = false;
                            }
                        } catch (\Throwable) {
                            $valid = false;
                        }
                    }
                }
            }

            $signers[$signerId] = [
                'subjectCn' => $subjectCn,
                'fingerprint' => $fingerprint,
                'certType' => $certType,
                'valid' => $valid,
            ];
            if (!$valid) {
                $allValid = false;
            }
        }

        return [true, $allValid, $signers];
    }

    /**
     * 从 SF 文本中取某字段值（按 "Key: Value" 解析）。
     */
    private static function extractSfField(string $sf, string $key): ?string
    {
        $normalized = str_replace("\r\n", "\n", $sf);
        foreach (explode("\n", $normalized) as $line) {
            $sep = strpos($line, ': ');
            if ($sep === false) {
                continue;
            }
            if (substr($line, 0, $sep) === $key) {
                return substr($line, $sep + 2);
            }
        }
        return null;
    }

    /**
     * 解析 {SIGNER}.EC 自定义二进制 blob。
     *
     * 布局：algoId u32LE | sigLen u32LE | sig(sigLen) | certLen u32LE | certDER。
     *
     * @return array{0:string,1:string}|null [signature, certDer]
     */
    private static function parseEcBlob(string $ec): ?array
    {
        try {
            $r = new ByteReader($ec);
            $algoId = $r->u32le();
            if ($algoId !== Constants::SIG_ALGO_ED25519_BLAKE3) {
                return null;
            }
            $sigLen = $r->u32le();
            if ($sigLen !== Constants::ED25519_SIG_LEN) {
                return null;
            }
            $sig = $r->bytes($sigLen);
            $certLen = $r->u32le();
            $certDer = $r->bytes($certLen);
            return [$sig, $certDer];
        } catch (\Throwable) {
            return null;
        }
    }

    // ------------------------------------------------------------------
    // Layer 2
    // ------------------------------------------------------------------

    /**
     * @return array{0:bool,1:bool,2:array<int,array{subjectCn:?string,fingerprint:?string,certType:?string,valid:bool}>}
     */
    private static function verifyLayer2(ZipReader $zip): array
    {
        $data = $zip->rawData();
        $cdOffset = $zip->centralDirectoryOffset();
        $eocdOffset = $zip->eocdOffset();

        // 1) CD 前 16 字节必须是魔数，否则无 Layer 2。
        if ($cdOffset < 16) {
            return [false, false, []];
        }
        $magic = substr($data, $cdOffset - 16, 16);
        if ($magic !== Constants::L2_BLOCK_MAGIC) {
            return [false, false, []];
        }

        try {
            $r = new ByteReader($data);
            $magicStart = $cdOffset - 16;
            // 2) trailing size_of_block 在 magicStart-8。
            $trailingSize = $r->u64leAt($magicStart - 8);
            $blockStart = $cdOffset - 8 - $trailingSize;
            if ($blockStart < 0) {
                return [false, false, []];
            }
            // 3) leading size 必须等于 trailing。
            $leadingSize = $r->u64leAt($blockStart);
            if ($leadingSize !== $trailingSize) {
                return [false, false, []];
            }
            $blockSize = $cdOffset - $blockStart;
            $block = substr($data, $blockStart, $blockSize);

            // 4) 重建「移除签名块后的原始 ZIP」并回填 EOCD 的 CD 偏移。
            $entries = substr($data, 0, $blockStart);
            $cdAndEocd = substr($data, $cdOffset);
            $original = $entries . $cdAndEocd;
            // 新 EOCD 偏移 = eocdOffset - blockSize；回填其 +16 处 u32 = cdOffset - blockSize。
            $newEocd = $eocdOffset - $blockSize;
            $original = substr_replace($original, pack('V', $cdOffset - $blockSize), $newEocd + 16, 4);

            // 5) 分块 BLAKE3 top digest。
            $topDigest = self::chunkedTopDigest($original);

            // 6) 解析签名块取 signers，逐个校验。
            $signers = self::parseAndVerifyL2Block($block, $topDigest);
            if (count($signers) === 0) {
                return [true, false, []];
            }
            $allValid = true;
            foreach ($signers as $s) {
                if (!$s['valid']) {
                    $allValid = false;
                }
            }
            return [true, $allValid, $signers];
        } catch (\Throwable) {
            return [true, false, []];
        }
    }

    /**
     * 计算 §6.2.2 的分块 BLAKE3 top digest。
     */
    private static function chunkedTopDigest(string $protected): string
    {
        $chunkSize = Constants::CHUNK_SIZE;
        $len = strlen($protected);
        $chunkCount = ($len === 0) ? 1 : intdiv($len + $chunkSize - 1, $chunkSize);

        $concat = '';
        for ($i = 0; $i < $chunkCount; $i++) {
            $chunk = substr($protected, $i * $chunkSize, $chunkSize);
            // chunk_digest = BLAKE3( 0xA5 ‖ u32_le(len) ‖ chunk )
            $cd = Blake3::hash(chr(Constants::L2_CHUNK_PREFIX) . pack('V', strlen($chunk)) . $chunk);
            $concat .= $cd;
        }
        // top = BLAKE3( 0x5A ‖ u32_le(chunk_count) ‖ chunk_digests... )
        return Blake3::hash(chr(Constants::L2_TOP_PREFIX) . pack('V', $chunkCount) . $concat);
    }

    /**
     * 解析 Layer 2 签名块，校验每个签名者。
     *
     * 块结构：size(u64) | pair_size(u64) | pair_id(u32) | signers_data | size(u64) | magic(16)。
     * signers_data 内是一个或多个 signer blob（这里参考实现写一个）。
     *
     * @return array<int,array{subjectCn:?string,fingerprint:?string,certType:?string,valid:bool}>
     */
    private static function parseAndVerifyL2Block(string $block, string $topDigest): array
    {
        $r = new ByteReader($block);
        $r->u64le(); // 跳过 leading size_of_block
        $pairSize = $r->u64le();

        // [P1 security] pairSize 必须 >= 4（至少容纳 pairId u32），
        // 且不能超过 PHP_INT_MAX（防止 u64 -> signed 溢出）。
        // （audit v2 PAIRSIZE-GUARD）
        if ($pairSize < 4 || $pairSize > PHP_INT_MAX) {
            return [];
        }

        $pairId = $r->u32le();
        if ($pairId !== Constants::L2_PAIR_ID) {
            return [];
        }
        $signersData = $r->bytes($pairSize - 4);

        // 解析单个 signer blob。
        $sr = new ByteReader($signersData);
        $signers = [];

        // 参考实现写入一个 signer；这里按需循环到数据耗尽。
        while ($sr->remaining() > 0) {
            $signedDataLen = $sr->u32le();
            $signedData = $sr->bytes($signedDataLen);

            $sigAlgo = $sr->u32le();
            $sigLen = $sr->u32le();
            $sig = $sr->bytes($sigLen);
            $pkLen = $sr->u32le();
            $pubKey = $sr->bytes($pkLen);

            $valid = true;
            $subjectCn = null;
            $fingerprint = null;
            $certType = null;

            // signed_data 内部：digest_alg u32 | digest 32 | cert_len u32 | cert_der。
            $dr = new ByteReader($signedData);
            $digestAlg = $dr->u32le();
            $digest = $dr->bytes(32);
            $certLen = $dr->u32le();
            $certDer = $dr->bytes($certLen);

            $fingerprint = bin2hex(Blake3::hash($certDer));

            // 1) digest_matches：stored digest == recomputed top digest。
            if (!hash_equals($topDigest, $digest)) {
                $valid = false;
            }
            // 2) sig_valid：Ed25519 over signed_data。
            if ($sigAlgo !== Constants::SIG_ALGO_ED25519_BLAKE3
                || $sigLen !== Constants::ED25519_SIG_LEN
                || $pkLen !== Constants::ED25519_PUBKEY_LEN) {
                $valid = false;
            } elseif (!Ed25519::verify($signedData, $sig, $pubKey)) {
                $valid = false;
            }
            // 3) cert_time_valid。
            try {
                $cert = Der::parseCertificate($certDer);
                $subjectCn = $cert->subjectCn;
                $certType = $cert->isSelfSigned() ? 'self-signed' : 'ca-issued';
                $now = time();
                if ($now < $cert->notBefore || $now > $cert->notAfter) {
                    $valid = false;
                }
            } catch (\Throwable) {
                $valid = false;
            }

            $signers[] = [
                'subjectCn' => $subjectCn,
                'fingerprint' => $fingerprint,
                'certType' => $certType,
                'valid' => $valid,
            ];
        }

        return $signers;
    }
}
