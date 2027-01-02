import { AsnParser } from '@peculiar/asn1-schema';
import { BasicConstraints, Certificate, KeyUsage, id_ce_basicConstraints, id_ce_keyUsage } from '@peculiar/asn1-x509';
import { X509Certificate } from '@peculiar/x509';
import { getWebCrypto } from './iso/getWebCrypto.js';
import { isCertRevoked } from './isCertRevoked.js';

/**
 * 颁发者不是合法 CA 或 keyUsage 缺少 keyCertSign 时抛出的内部错误
 */
class InvalidIssuerCA extends Error {
    constructor(message) {
        super(message), this.name = 'InvalidIssuerCA';
    }
}
/**
 * 证书链中颁发者无法为下一证书签名或根证书非自签名时抛出的内部错误
 * >查看定义:@see {@link InvalidSubjectAndIssuer}
 * @extends {Error}
 */
class InvalidSubjectAndIssuer extends Error {
    constructor() {
        const message = '证书主体与颁发者不匹配';
        super(message), this.name = 'InvalidSubjectAndIssuer';
    }
}
const assertCertNotRevoked = async certificate => {
    const revoked = await isCertRevoked(certificate);
    if (revoked) throw new Error('证书路径中发现已被吊销的证书');
}, assertCertIsWithinValidTimeWindow = (notBefore, notAfter) => {
    const now = new Date(Date.now());
    if (notBefore > now || notAfter < now) throw new Error('证书尚未生效或已过期');
}, assertIssuerIsValidCA = (issuerCert, remainingDepth) => {
    let parsed;
    try {
        parsed = AsnParser.parse(issuerCert.rawData, Certificate);
    } catch (_err) {
        throw new InvalidSubjectAndIssuer();
    }
    const tbs = parsed.tbsCertificate;
    let ca = false, keyCertSign = false, keyUsagePresent = false, pathLen = null;
    if (tbs.extensions) {
        for (const ext of tbs.extensions) {
            if (ext.extnID === id_ce_basicConstraints) {
                const _bc = AsnParser.parse(ext.extnValue, BasicConstraints);
                ca = !!_bc.cA;
                if (_bc.pathLenConstraint !== undefined && _bc.pathLenConstraint !== null) pathLen = _bc.pathLenConstraint;
            }
            else if (ext.extnID === id_ce_keyUsage) {
                const ku = AsnParser.parse(ext.extnValue, KeyUsage);
                keyUsagePresent = true;
                keyCertSign = !!ku && (ku.keyCertSign === true || JSON.stringify(ku).includes('keyCertSign'));
            }
        }
    }
    if (!ca) throw new InvalidIssuerCA('颁发者不是合法 CA(cA=false)');
    if (keyUsagePresent && !keyCertSign) throw new InvalidIssuerCA('颁发者 keyUsage 缺少 keyCertSign');
    if (pathLen !== null && typeof remainingDepth === 'number' && remainingDepth >
        pathLen) throw new Error('证书链超出 pathLenConstraint 限制');
}, isSelfSigned = cert => cert.subject === cert.issuer;
/**
 * 遍历 PEM 证书数组,确保它们形成正确的证书链
 * - 校验规则:颁发者须为合法 CA(cA=true),存在 keyUsage 扩展时须含 keyCertSign,签名链须链到配置的信任锚;
 * >查看定义:@see {@link validateCertificatePath}
 *
 * @param {string[]} x5cCertsPEM - 待验证的 X.509 证书链(PEM 格式),通常是 `x5c.map(convertASN1toPEM)` 的结果
 * @param {string[]} [trustAnchorsPEM=[]] - 信任锚证书列表(PEM 格式),用于验证 x5c 证书链的根信任
 * @returns {Promise<boolean>} 当证书路径验证成功时返回 true,否则抛出错误
 */
const validateCertificatePath = async (x5cCertsPEM, trustAnchorsPEM = []) => {
    if (trustAnchorsPEM.length === 0) return true;

    const WebCrypto = await getWebCrypto(), x5cCertsParsed = x5cCertsPEM.map(certPEM => new X509Certificate(certPEM)),
        trustAnchorsParsed = trustAnchorsPEM.map(certPEM => {
            try {
                return new X509Certificate(certPEM);
            } catch (err) {
                throw new Error(`无法解析信任锚证书:\n${certPEM}`, { cause: err });
            }
        }), validTrustAnchors = [], anchorPEMSet = new Set(trustAnchorsParsed.map(a => a.toString()));

    for (let i = 0; i < x5cCertsParsed.length; i++) {
        const cert = x5cCertsParsed[i], certPEM = x5cCertsPEM[i];
        try {
            await assertCertNotRevoked(cert);
        } catch (_err) {
            throw new Error(`x5c 中发现已被吊销的证书:\n${certPEM}`);
        }
        try {
            assertCertIsWithinValidTimeWindow(cert.notBefore, cert.notAfter);
        } catch (_err) {
            throw new Error(`x5c 中发现超出有效期范围的证书:\n${certPEM}`);
        }
    }

    let invalidFlag = false, lastIssuerError = null;
    for (let i = 0; i < trustAnchorsParsed.length; i++) {
        const cert = trustAnchorsParsed[i];
        try {
            await assertCertNotRevoked(cert);
            assertCertIsWithinValidTimeWindow(cert.notBefore, cert.notAfter);
            validTrustAnchors.push(cert);
        } catch (_err) { continue; }
    }
    if (validTrustAnchors.length === 0) throw new Error('没有可用于验证 x5c 的有效信任锚');

    for (const anchor of trustAnchorsParsed) {
        try {
            const tail = x5cCertsParsed[x5cCertsParsed.length - 1],
                x5cHasSelfSignedTail = x5cCertsParsed.length > 0 && isSelfSigned(tail);
            let chainCerts;
            if (x5cHasSelfSignedTail) {
                if (!anchorPEMSet.has(tail.toString())) throw new InvalidSubjectAndIssuer();
                chainCerts = x5cCertsParsed;
            }
            else chainCerts = x5cCertsParsed.concat([anchor]);

            if (new Set(chainCerts.map(c => c.toString())).size !== chainCerts.length)
                throw new Error('无效的证书路径:发现重复证书');

            for (let i = 0; i < chainCerts.length - 1; i++) {
                const subject = chainCerts[i], issuer = chainCerts[i + 1];
                assertIssuerIsValidCA(issuer, i);
                const ok = await subject.verify({ publicKey: issuer.publicKey, signatureOnly: true }, WebCrypto);
                if (!ok) throw new InvalidSubjectAndIssuer();
            }
            invalidFlag = false;
            break;
        } catch (err) {
            if (err instanceof InvalidSubjectAndIssuer || err instanceof InvalidIssuerCA)
                invalidFlag = true, lastIssuerError = err;
            else throw new Error('验证证书路径时发生意外错误', { cause: err });
        }
    }

    if (invalidFlag) throw lastIssuerError ?? new InvalidSubjectAndIssuer();
    return true;
};

export { validateCertificatePath, InvalidSubjectAndIssuer };