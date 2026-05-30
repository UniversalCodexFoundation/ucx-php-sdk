<?php

/**
 * Unicodex UCX SDK — 最小 DER/ASN.1 解析器（X.509 子集）
 *
 * 为什么自带？
 *   Layer 1/2 验签只需要从 X.509 证书里取三样东西：
 *     1) subjectPublicKeyInfo 中的 32 字节原始 Ed25519 公钥（SPKI OID 1.3.101.112）；
 *     2) validity 的 notBefore/notAfter（用于时间窗校验）；
 *     3) subject 与 issuer 的 CN（用于 self-signed 判定与展示）。
 *   不需要完整 X.509 路径校验。为保持 SDK 自包含（不强依赖 phpseclib），
 *   这里实现一个仅覆盖上述需求的最小 DER 解析器。若宿主已装 phpseclib，
 *   也可自行替换，但本实现已足够。
 *
 * 仅支持 DER（定长编码）。
 *
 * MIT OR Apache-2.0
 */

declare(strict_types=1);

namespace Unicodex\Ucx\Internal;

use Unicodex\Ucx\Exception\ParseException;

/** 最小 DER 解析器。 */
final class Der
{
    private const ED25519_OID_DER = "\x06\x03\x2B\x65\x70"; // OID 1.3.101.112 的 DER（不含外层 SEQUENCE）
    private const CN_OID_DER = "\x06\x03\x55\x04\x03";       // OID 2.5.4.3 (commonName)

    /**
     * 读取一个 TLV 头，返回其信息。
     *
     * @throws ParseException 非法长度编码
     */
    public static function readTlv(string $buf, int $offset): DerTlv
    {
        $len = strlen($buf);
        if ($offset + 2 > $len) {
            throw new ParseException('DER: truncated TLV header');
        }
        $tag = ord($buf[$offset]);
        $lenByte = ord($buf[$offset + 1]);
        $p = $offset + 2;
        if ($lenByte < 0x80) {
            $valueLen = $lenByte;
        } else {
            $numBytes = $lenByte & 0x7F;
            if ($numBytes === 0 || $numBytes > 4 || $p + $numBytes > $len) {
                throw new ParseException('DER: invalid long-form length');
            }
            $valueLen = 0;
            for ($i = 0; $i < $numBytes; $i++) {
                $valueLen = ($valueLen << 8) | ord($buf[$p + $i]);
            }
            $p += $numBytes;
        }
        if ($p + $valueLen > $len) {
            throw new ParseException('DER: value exceeds buffer');
        }
        return new DerTlv($tag, $p, $valueLen, $p + $valueLen);
    }

    /**
     * 解析整张 X.509 证书 DER，提取验签所需要素。
     *
     * @throws ParseException 结构非法或缺少 Ed25519 SPKI
     */
    public static function parseCertificate(string $der): CertInfo
    {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        $cert = self::readTlv($der, 0);
        if (($cert->tag & 0x1F) !== 0x10) { // SEQUENCE
            throw new ParseException('DER: certificate not a SEQUENCE');
        }
        // 进入 tbsCertificate（第一个子元素，也是 SEQUENCE）。
        $tbs = self::readTlv($der, $cert->valueStart);
        if (($tbs->tag & 0x1F) !== 0x10) {
            throw new ParseException('DER: tbsCertificate not a SEQUENCE');
        }

        // 提取 Ed25519 公钥：在整张证书中定位「Ed25519 OID 后的 BIT STRING」。
        $pubKey = self::extractEd25519PublicKey($der, $tbs->valueStart, $tbs->end);

        // 提取 validity（notBefore/notAfter）。
        [$notBefore, $notAfter] = self::extractValidity($der, $tbs->valueStart, $tbs->end);

        // 提取 subject CN 与 issuer CN（按 tbs 中出现顺序：issuer 在前，subject 在后）。
        [$issuerCn, $subjectCn] = self::extractCns($der, $tbs->valueStart, $tbs->end);

        return new CertInfo($pubKey, $subjectCn, $issuerCn, $notBefore, $notAfter);
    }

    /**
     * 在 tbsCertificate 范围内找到 SubjectPublicKeyInfo 的 Ed25519 公钥（32 字节）。
     *
     * 策略：SPKI 形如 SEQUENCE { AlgorithmIdentifier{ OID 1.3.101.112 }, BIT STRING }。
     * 在 tbs 字节里搜索 Ed25519 OID 的 DER，其后应紧跟（在同一 SEQUENCE 内）一个
     * BIT STRING，去掉首个「unused bits」字节后剩 32 字节即为原始公钥。
     */
    private static function extractEd25519PublicKey(string $buf, int $start, int $end): string
    {
        $region = substr($buf, $start, $end - $start);
        $pos = strpos($region, self::ED25519_OID_DER);
        if ($pos === false) {
            throw new ParseException('DER: Ed25519 SPKI OID not found');
        }
        // OID 后面（在 AlgorithmIdentifier 的 SEQUENCE 之后）是 BIT STRING。
        // 从 OID 结束处开始向后扫描，找到第一个 BIT STRING (tag 0x03)。
        $scan = $start + $pos + strlen(self::ED25519_OID_DER);
        // AlgorithmIdentifier 可能没有 parameters（Ed25519 通常无）。
        // 逐个 TLV 前进，直到遇到 BIT STRING。
        $p = $scan;
        // 但 $scan 可能正处在某个 SEQUENCE 的末尾；为稳健，直接在剩余缓冲中找 BIT STRING。
        while ($p < $end) {
            $tlv = self::readTlv($buf, $p);
            if (($tlv->tag & 0x1F) === 0x03) { // BIT STRING
                // BIT STRING 首字节是 unused-bits 计数（应为 0）。
                if ($tlv->valueLength < 1) {
                    throw new ParseException('DER: empty BIT STRING');
                }
                $unused = ord($buf[$tlv->valueStart]);
                $keyBytes = substr($buf, $tlv->valueStart + 1, $tlv->valueLength - 1);
                if ($unused !== 0 || strlen($keyBytes) !== 32) {
                    throw new ParseException('DER: unexpected Ed25519 public key length');
                }
                return $keyBytes;
            }
            // 若当前是 constructed，进入其内部继续找；否则跳过。
            if (($tlv->tag & 0x20) !== 0) {
                $p = $tlv->valueStart; // 进入内部
            } else {
                $p = $tlv->end;
            }
        }
        throw new ParseException('DER: Ed25519 BIT STRING not found');
    }

    /**
     * 提取 validity（notBefore, notAfter）为 Unix 时间戳。
     *
     * tbsCertificate 结构：[version?] serialNumber signatureAlg issuer validity subject ...
     * validity ::= SEQUENCE { notBefore Time, notAfter Time }。
     * 这里按 tbs 顶层子元素顺序定位到第一个「内含两个 UTCTime/GeneralizedTime 的 SEQUENCE」。
     *
     * @return array{0:int,1:int}
     */
    private static function extractValidity(string $buf, int $start, int $end): array
    {
        $p = $start;
        while ($p < $end) {
            $tlv = self::readTlv($buf, $p);
            if (($tlv->tag & 0x1F) === 0x10) { // SEQUENCE
                // 试探：是否内部恰好是两个 Time。
                try {
                    $a = self::readTlv($buf, $tlv->valueStart);
                    if (self::isTime($a->tag) && $a->end <= $tlv->end) {
                        $b = self::readTlv($buf, $a->end);
                        if (self::isTime($b->tag) && $b->end <= $tlv->end) {
                            $nb = self::parseTime($buf, $a);
                            $na = self::parseTime($buf, $b);
                            return [$nb, $na];
                        }
                    }
                } catch (ParseException) {
                    // 非 validity，继续。
                }
            }
            $p = $tlv->end;
        }
        throw new ParseException('DER: validity not found');
    }

    /** 标签是否为 UTCTime(0x17) 或 GeneralizedTime(0x18)。 */
    private static function isTime(int $tag): bool
    {
        $t = $tag & 0x1F;
        return $t === 0x17 || $t === 0x18;
    }

    /** 解析 UTCTime/GeneralizedTime 为 Unix 时间戳。 */
    private static function parseTime(string $buf, DerTlv $tlv): int
    {
        $s = substr($buf, $tlv->valueStart, $tlv->valueLength);
        $t = $tlv->tag & 0x1F;
        // UTCTime: YYMMDDHHMMSSZ；GeneralizedTime: YYYYMMDDHHMMSSZ。
        if ($t === 0x17) {
            // YYMMDDHHMMSSZ
            $dt = \DateTime::createFromFormat('ymdHis\Z', $s, new \DateTimeZone('UTC'));
        } else {
            $dt = \DateTime::createFromFormat('YmdHis\Z', $s, new \DateTimeZone('UTC'));
        }
        if ($dt === false) {
            throw new ParseException('DER: bad time format');
        }
        return $dt->getTimestamp();
    }

    /**
     * 提取 issuer CN 与 subject CN（按 tbs 中出现顺序：issuer 在 validity 之前，
     * subject 在 validity 之后）。
     *
     * 简化实现：在整个 tbs 范围内按出现顺序收集所有「commonName OID 紧跟的字符串」，
     * 第一个视为 issuer CN，第二个视为 subject CN（自签名时两者文本相同）。
     *
     * @return array{0:?string,1:?string} [issuerCn, subjectCn]
     */
    private static function extractCns(string $buf, int $start, int $end): array
    {
        $cns = [];
        $region = substr($buf, $start, $end - $start);
        $base = $start;
        $offset = 0;
        while (($idx = strpos($region, self::CN_OID_DER, $offset)) !== false) {
            // CN_OID 后面紧跟一个字符串类型（PrintableString 0x13 / UTF8String 0x0C 等）。
            $afterOid = $base + $idx + strlen(self::CN_OID_DER);
            try {
                $strTlv = self::readTlv($buf, $afterOid);
                $val = substr($buf, $strTlv->valueStart, $strTlv->valueLength);
                $cns[] = $val;
            } catch (ParseException) {
                // 忽略，继续找。
            }
            $offset = $idx + strlen(self::CN_OID_DER);
        }
        $issuer = $cns[0] ?? null;
        $subject = $cns[1] ?? ($cns[0] ?? null);
        // 注意：X.509 顺序是 issuer 在前、subject 在后。若只找到一个，二者相同（自签名）。
        if (count($cns) >= 2) {
            return [$cns[0], $cns[1]];
        }
        return [$issuer, $subject];
    }

    /**
     * 解码单段 PEM（指定 label），返回 DER 字节。
     *
     * @throws ParseException label 不符或 base64 非法
     */
    public static function pemToDer(string $pem, string $expectedLabel = 'CERTIFICATE'): string
    {
        $begin = "-----BEGIN {$expectedLabel}-----";
        $endMark = "-----END {$expectedLabel}-----";
        $bpos = strpos($pem, $begin);
        $epos = strpos($pem, $endMark);
        if ($bpos === false || $epos === false || $epos <= $bpos) {
            throw new ParseException("PEM: missing {$expectedLabel} block");
        }
        $b64 = substr($pem, $bpos + strlen($begin), $epos - ($bpos + strlen($begin)));
        $b64 = preg_replace('/\s+/', '', $b64) ?? '';
        $der = base64_decode($b64, true);
        if ($der === false) {
            throw new ParseException('PEM: invalid base64');
        }
        return $der;
    }
}
