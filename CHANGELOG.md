# 变更日志
## [2.1.20] - 2026-12-29 21:11
### 优化
- 优化了'helpers\validateCertificatePath.js'文件细节;

## [2.1.19] - 2026-12-29 16:20
### 安全
- 证书链校验加固(延续 GHSA-6hxq-p678-4hr2):颁发者校验新增 basicConstraints pathLenConstraint 校验,主循环按中间 CA 层数传递剩余深度,超出 pathLen 的链予以拒绝。
- 未配置信任锚跳过信任路径校验时输出告警日志,提示攻击面,便于部署方感知。

## [2.1.18] - 2026-12-29 16:10
### 安全
- 修复证书链校验绕过漏洞 (GHSA-6hxq-p678-4hr2):validateCertificatePath 此前未强制校验证书链是否链到受信任的根,也未校验颁发者的 CA 基本约束与 keyCertSign,攻击者可伪造自签证书链通过校验;现强制每个颁发者为合法 CA(cA=true 且 keyCertSign),且证书链必须链到配置的信任锚(未配置信任锚时保持原有跳过行为);
### 修复
- KeyUsage 解析兼容性:assertIssuerIsValidCA 判定 keyCertSign 时,兼容 @peculiar/asn1-x509 将 KeyUsage 解析为命名位串(如 ["crlSign","keyCertSign"])的情况,判定统一为 `ku.keyCertSign === true || JSON.stringify(ku).includes('keyCertSign')`,避免误拒合法 CA 证书链;