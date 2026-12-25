# sigcover


[![ci](https://github.com/xuange-hu/sigcover/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/sigcover/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/sigcover/releases/tag/v1)

**发布包签了名,sidecar 却裸奔。sigcover 计算签名覆盖率,把未签可执行文件、有签名无 provenance、孤儿签名一一列出。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd sigcover
python -m pip install "sigcover @ git+https://github.com/xuange-hu/sigcover@v1"
python -m sigcover --release config/release.json
python -m sigcover --release config/release.json --format json
python -m sigcover --release config/release.json --fail-on critical
```

第一条命令输出：

```text
sigcover report
  scanned   : 3
  findings  : 4
  [critical] SC001 release.json:1 unsigned executable asset
             evidence: asset=tool-1.0.whl signed=false
  [high    ] SC002 release.json:2 signature without provenance
             evidence: asset=tool-1.0.tar.gz provenance=false
  [medium  ] SC003 release.json:1 coverage below declared threshold
             evidence: coverage=0.33 threshold=0.80
  [medium  ] SC004 release.json:1 orphan signature record
             evidence: signature asset=ghost.sig
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| SC001 | critical | an executable release asset has no signature |
| SC002 | high | asset is signed but has no provenance attestation |
| SC003 | medium | signature coverage is lower than the release policy requires |
| SC004 | medium | a signature references an asset that does not exist |

## 设计要点

- A signature record and an asset flag are both accepted as proof of signing, so either pipeline style works.
- Coverage is computed from the same asset set that produced the individual findings, avoiding a second source of truth.
- Orphan signatures are reported because they usually mean a renamed or deleted artifact was never re-signed.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：SLSA 与软件工厂安全要求「每个发布工件都有签名 + provenance」。attest-chain 管证明链,sigcover 补覆盖率视角——没有覆盖率数字就没有可执行的门禁。

## 许可

MIT — xuange-hu
