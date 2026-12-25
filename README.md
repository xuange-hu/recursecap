# recursecap


[![ci](https://github.com/xuange-hu/recursecap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/recursecap/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/recursecap/releases/tag/v1)

**解析器递归没上限，攻击者用嵌套对象把栈打穿或绕过沙箱的递归防线。recursecap 用「声明的解析深度 × 是否设上限 × 攻击者可控」判断哪里缺 caps。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd recursecap
python -m pip install "recursecap @ git+https://github.com/xuange-hu/recursecap@v1"
python -m recursecap --parsers config/parsers.json
python -m recursecap --parsers config/parsers.json --format json
python -m recursecap --parsers config/parsers.json --fail-on critical
```

第一条命令输出：

```text
recursecap report
  scanned   : 3
  findings  : 4
  [critical] RC001 parsers.json:1 no depth cap on recursive parser
             evidence: deepMerge: recursive max_depth=null
  [high    ] RC004 parsers.json:1 untrusted input drives recursion
             evidence: deepMerge: input=untrusted
  [high    ] RC004 parsers.json:2 untrusted input drives recursion
             evidence: yamlLoad: input=untrusted
  [medium  ] RC003 parsers.json:2 cap above safe ceiling
             evidence: yamlLoad: max_depth=2000
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| RC001 | critical | parser recurses with no max-depth bound |
| RC002 | high | cap is declared but enforcement flag is off |
| RC003 | medium | declared cap exceeds a safe recursion ceiling |
| RC004 | high | recursive parser consumes attacker-controlled input |

## 设计要点

- A recursive parser with no max_depth is critical regardless of input trust — stack exhaustion is the baseline.
- Declared caps above 512 are flagged as above a conservative safe ceiling (RC003).
- enforced=false separates 'we thought we were safe' from 'we are safe'.
- Untrusted recursive input is an independent amplifier, not a replacement for the cap check.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 CVE-2026-103934 Enclave 明确点名「property name and recursion flaws」。与 protoworm 的属性名不同：这里只审递归深度上限是否设置与是否可绕过。

## 许可

MIT — xuange-hu
