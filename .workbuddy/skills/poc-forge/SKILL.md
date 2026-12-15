[SKILL.md](https://github.com/user-attachments/files/36374458/SKILL.md)
---
name: poc-forge
description: |
  LD-POC 仓库的 POC 生产流水线。用户分享漏洞文章、公告、链接、截图、PDF 或现成 POC 片段后，
  按固定 SOP 走完：抽取字段 -> 归位分类目录 -> 生成对齐仓库范式的 poc.py -> 本地 mock 自测
  -> 按标准五步流水线跑 -> 更新漏洞台账与分类索引 -> 按固定格式交付。
  触发关键词：分享漏洞文章、这篇文章的漏洞、POC 制作、写 POC、做出来、复现这个漏洞、
  漏洞分析、CVE 复现、造个脚本、漏洞脚本、验证脚本、EXP、批量检测脚本、
  把这个文章里的 POC 实现了、按文章写个 poc、加进 LD-POC。
  只要用户贴了带漏洞细节/POC 的内容并表达"做成脚本"的意图，就必须用本技能。
agent_created: true
version: "v1.1"
updated: "2026-12-03"
---

# LD-POC 的 POC 生产流水线

> 目标：把一篇漏洞文章稳定地变成**能跑、能批量、能交付、有台账、可复跑**的脚本。
> 本技能只做"静态分析 + 脚本生产 + 本地自测"。对真实目标发请求，走 §6 的闸门。

## 0. 适用范围

**用**：用户分享漏洞文章/公告/推文/截图/PDF/源码片段，要求做 POC、写验证脚本、复现、批量检测。
**不用**：纯挖洞（`src-hunting`）、纯白盒审计（`java-audit`）、只要文字总结不要脚本（直接答）。

## 1. 铁律（违反即返工）

1. **不编造事实**。文章没写的 CVE、影响版本、端点路径、认证要求，一律写 `待核实`。
2. **一个漏洞一个目录**。脚本、payload、证据、结果 CSV 只待在自己的目录里，公共能力进 `lib/`、`tools/`。
3. **不硬编码目标**。IP、域名、Cookie、账号一律走参数或 `-f` 目标文件。
4. **不内置 gadget / 二进制 payload**。`.ser`、`.bin`、内存马只放 `payload/`，仓库只留 `gen.sh`。
5. **写脚本不需要授权，跑利用需要**。静态构造随便写；`--verify` / `--exec` 打到真实目标前先确认授权与环境性质。

## 2. 标准五步流水线（用户日常就是这么跑的）

这是本仓库的**既定工作流**，新脚本必须能直接嵌进这五步，不额外加胶水：

```bash
# 1. 探活：只看端点在不在、有没有被拦
python poc.py -f targets.txt --check -t 3 -o check.csv
# 2. 筛出可达的
python ../../tools/filter_targets.py check.csv --status REACH -o reach.txt
# 3. 无害验证：时延对比 / marker 回显
python poc.py -f reach.txt --verify --sleep 3 -t 3 -o verify.csv
# 4. 只留确认命中的
python ../../tools/filter_targets.py verify.csv --status VULN -o vuln.txt
# 5. 取数（仅限授权环境）
python poc.py -f vuln.txt --exec -q "db_name()" --i-have-authorization
```

配套工具（已存在，别重写）：

| 工具 | 作用 |
|---|---|
| `tools/filter_targets.py` | 按 `status` 筛目标，输出下一轮 `targets.txt`。支持 `--status VULN SUSPECT`、`--exclude`、`--count` |
| `tools/attribute_target.py` | 资产归属 / 属性补全 |
| `tools/icp_lookup.py` | ICP 备案查询 |
| `tools/new_poc.py` | 从 `_template` 生成漏洞目录 |
| `tools/add_ledger.py` | 向台账追加一行：自动编号、逗号转义、原子写入，防错列 |

**流水线对脚本的硬要求**（做不到就嵌不进去）：
- `-o` 导出的 CSV 必须含 `target` 和 `status` 两列（`filter_targets.py` 靠这两列吃饭）
- 状态值必须落在八种之内（见 §5），否则筛不出来
- 时延型漏洞必须支持 `--sleep`，取数必须支持 `-q/--query`
- 无人值守（定时任务/脚本串联）时 `--exec` 要加 `--no-confirm`，否则会卡在交互确认

## 3. 八步 SOP

### Step 1 · 拆解文章 → 填信息卡

按 `references/article-intake.md` 逐项抽取，抽完自查**哪些格子是空的**。
缺关键项时按来源优先级补：官方公告 > 厂商补丁/commit > 作者原文 > 二手转述。
补来的信息在台账备注标来源，例如 `版本取自厂商公告 id=792`。

**抽完必须落盘**，别只留在对话里：
- 填得上的字段 → 该漏洞目录 `README.md` 的表格（列名一一对应）
- 填不上的字段 → `notes.md` 的「待核实清单」，交付时要逐条点出来

### Step 2 · 定位分类目录

现有分类：`NC漏洞` `OA漏洞` `DLP漏洞` `U8C漏洞` `畅捷通漏洞`。
- 属于已有产品线 → 直接放进对应目录
- 全新产品线 → 新建 `<产品线>漏洞`，并照现有格式补一个该目录的 `README.md` 索引
- 拿不准就问一句，别造只有一条记录的孤儿分类

### Step 3 · 建目录

```bash
python tools/new_poc.py --category "<分类>" --name "<产品><组件>-<漏洞类型>"
```

命名：不加空格，`-` 连接。例：`畅捷通T+-POSSyncService-SQL注入`。
禁止 `CVE-XXXX-XXXX漏洞` 这种只描述来源、不描述对象的命名。

### Step 4 · 写 poc.py

从 `_template/poc.py` 复制（模板已对齐 v2 范式），按 `references/script-paradigm.md` 填空。
硬性要求，缺一项算未完成：

- 三档：`--check`（默认）/ `--verify` / `--exec`，`--exec` 受 `--i-have-authorization` 守卫
- 八状态：`VULN SUSPECT BLOCKED REACH NOVULN SAFE DOWN ERROR`
- `Result` 字段顺序：`target,status,method,code,delay,output,note,snippet,elapsed`
- 单目标 `-u` + 批量 `-f` + 线程池（默认 `-t 3`）+ `--delay ≥0.3`
- `--confirm` 二次确认默认开，批量时用 `--no-confirm`
- `-o` 导出 `.csv`（`utf-8-sig`）/ `.json`
- `summarize(results, mode)`：状态分布 + HTTP 码分布 + 模式化告警
- 时延型：`--sleep`；取数型：`-q/--query`、`--max-len`、`--extract-sleep`
- 注入语法不许写死在 `do_verify()` 里，统一走 `INJECT_STYLE` + `build_injection()`，换漏洞类型只改常量

### Step 5 · 处理 payload

- 序列化链 → `payload/gen.sh` + `payload/README.md`，`.ser` 不入库
- 上传文件 → 放 `payload/`，路径相对脚本自身解析
- `--verify` 优先最无害的证明：DNSLog > 时延 > 回显 > 报错

### Step 6 · 本地 mock 自测

从 `_template/_mock_server.py` 复制到漏洞目录（`new_poc.py` 已自动带上），改 `--path` 后起桩：
`--mode ok/404/403/502` 覆盖四种响应，`--no-delay` 覆盖"可达但注入无效"。
至少跑通六个场景：200 命中 / 404 / 403 拦截 / 502 网关 / 不可达（改端口）/ 无时延。
结论写进 `notes.md`。**这是没有真实目标时唯一能证明脚本没写歪的手段。**

### Step 7 · 更新台账与索引

- 用 `tools/add_ledger.py` 追加台账（编号自动取「最后一行 +1」，别手写；CSV 里一个中文逗号就能错列）：

```bash
python tools/add_ledger.py --category "<分类>" --name "<漏洞目录名>" \
  --product "<产品/组件>" --type "<漏洞类型>" --version "待核实" \
  --precondition "<前置条件>" --verify "<验证方式>" --note "<mock 结论/来源>"
```
- 分类 `README.md` 索引加一行
- `notes.md` 记：待核实清单、mock 场景与结论、踩坑

### Step 8 · 按固定格式交付

```
1. 落位：<分类>/<漏洞目录>/
2. 脚本：poc.py（N 行），三档 + 批量 + 导出已实现，mock 通过 X/6
3. 待核实：影响版本 / 端点路径 / 认证要求 …
4. 怎么跑：check -> filter -> verify -> filter -> exec 五条命令
5. 下一步：需要你提供什么（版本号 / 抓包 / 靶场地址）
```

## 4. 信息抽取要点

按 `references/article-intake.md`。三个最容易翻车的点：

- **端点路径**：文章写 `/xxx/yyy.asmx`，实际可能有网关前缀、`;jsessionid`、大小写差异 → 做成 `--path` 可覆盖
- **前置条件**：是否需登录、是否需要开关、是否仅内网 → 写进台账"前置条件"，直接影响判定策略
- **验证方式**：作者有回显不代表目标有 → 判定要分级（VULN / SUSPECT / NOVULN），别二值化

## 5. 状态词表（八种，与 filter_targets.py 严格一致）

| 状态 | 含义 | 能否写"不存在漏洞" |
|---|---|---|
| `VULN` | 时延复核成立 / 回显确认 | 可写存在 |
| `SUSPECT` | 502/503/504、基线慢、时延可疑 | 不能 |
| `BLOCKED` | 301/302/401/403 拦截 | 不能，是"有东西挡着" |
| `REACH` | 路径可达，未验证 | 不能 |
| `NOVULN` | 可达且实测无时延（仅本次 payload） | 只能写"本次未复现" |
| `SAFE` | 仅指确认 404 | 仅指路径不存在 |
| `DOWN` | 连不上 | 不能 |
| `ERROR` | 脚本异常 | 不能 |

完整语义、判定阈值与代码骨架以 `references/script-paradigm.md` 为准，本表只是速查。两处冲突时改这份表，别改代码。

## 6. 安全闸门（靶场 vs 生产）

| 动作 | 靶场 / 自有环境 | 生产 / 客户环境 |
|---|---|---|
| 写脚本、静态分析、mock 自测 | 自由 | 自由 |
| `--check` | 自由 | 自由，控频 |
| `--verify` | 自由 | 允许，单次即止，并发 ≤3，delay ≥0.3 |
| `--exec` | 允许，需 `--i-have-authorization` | **默认拒绝**；明确书面授权 + 明确要求才做，只跑 `db_name()` / `id` 这类最小证明 |
| 拖库、改数据、删文件、落地后门 | 不做 | 绝对不做 |

靶场可以猛打，生产只做"证明存在"。这条不可混用。

## 7. 禁止清单

- ❌ 编造 CVE / 版本号 / 端点 / 作者
- ❌ 把文章里的 exploit 原样搬进来，不做无害化改造
- ❌ 一个漏洞建两个目录，或两个漏洞塞一个目录
- ❌ 改 `Result` 字段名 / 状态词表（会打断 `filter_targets.py`）
- ❌ 只写 `--exec` 不写 `--check`
- ❌ 台账不更新就交付
