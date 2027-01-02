# 变更日志
## [2.1.21] - 2027-01-02 21:21
### 修复
- 按 RFC 5280 6.1.4(n) 校验证书颁发者 keyUsage:仅当存在 keyUsage 扩展时才要求 keyCertSign,修复未携带 keyUsage 的合法 CA 证书链被误拒的问题;
- 证书路径校验失败时保留具体原因(颁发者不是合法 CA / keyUsage 缺少 keyCertSign),不再统一包装为通用错误,便于定位误拒;

## [2.1.20] - 2026-12-29 21:11
### 优化
- 优化了'helpers\validateCertificatePath.js'文件细节;

## [2.1.19] - 2026-12-29 16:20
### 安全
- 证书链校验加固(延续 GHSA-6hxq-p678-4hr2):颁发者校验新增 basicConstraints pathLenConstraint 校验,主循环按中间 CA 层数传递剩余深度,超出 pathLen 的链予以拒绝。
- 未配置信任锚跳过信任路径校验时输出告警日志,提示攻击面,便于部署方感知。