# 脚本范式 v2（现役标准）

对齐对象：`POC-0005 畅捷通T+`、`POC-0006 用友U8Cloud`。这两个是当前最新一代，新建脚本按它们来。

仓库里存在三代 `Result`，字段不兼容，**别照抄老脚本**：

| 代际 | 代表 | Result 字段 | CSV 表头 |
|---|---|---|---|
| v0 | NC 反序列化 | target,status,code,output,note,snippet,elapsed | 无 method/delay |
| v1 | 泛微（多 `os`） | target,status,code,os,output,… | 无 method/delay |
| v1.5 | 亿赛通（多 `delay`） | target,status,code,delay,output,… | 无 method |
| **v2** | 畅捷通 / U8C | target,status,method,code,delay,output,note,snippet,elapsed | 全字段 |

`tools/filter_targets.py` 只依赖 `target` + `status`，所以三代都能筛；但新脚本一律 v2，否则多注入点没法区分、时延证据也没处放。

## 一、状态词表（八种，不许增删）

| 状态 | 含义 | 能不能写"不存在漏洞" |
|---|---|---|
| `VULN` | 时延复核成立 / 回显确认 | 是，可写存在 |
| `SUSPECT` | 无法判定（基线慢、502/503/504、时延可疑未过复核） | **不能** |
| `BLOCKED` | 被 301/302/401/403 拦住 | **不能**，这是"有东西挡着" |
| `REACH` | 路径可达，尚未验证 | 不能 |
| `NOVULN` | 可达且已实测无时延（仅本次 payload/方法） | 只能写"本次未复现" |
| `SAFE` | 仅指确认 404 | 仅指路径不存在 |
| `DOWN` | 连不上 | **不能**，这是没测到 |
| `ERROR` | 脚本异常 | 不能 |

`BLOCKED` 和 `NOVULN` 是 v2 新增的两个关键状态：
- 老脚本把所有非 200 都塞 `SAFE`，结果 502 网关错误被算成"没漏洞"，报告直接失真
- `NOVULN` 用来区分"测过但无时延"与"404 根本不存在"

## 二、Result 字段（顺序即 CSV 列顺序）

```python
@dataclass
class Result:
    target: str
    status: str
    method: str = ""     # 哪个注入点/触发方法，多方法漏洞必填
    code: int = 0
    delay: float = 0.0   # 本次请求耗时，时延型漏洞的核心证据
    output: str = ""     # 取到的数据 / 命令回显
    note: str = ""       # 人话判定理由：基线 0.42s 注入 3.51s
    snippet: str = ""    # 响应片段，-v 才打印
    elapsed: float = 0.0
```

导出 CSV 表头就是：`target,status,method,code,delay,output,note,snippet,elapsed`
**`tools/filter_targets.py` 依赖 `target` 和 `status` 两列，改名会直接把流水线打断。**

## 三、参数清单

```python
src: -u / -f                    # 互斥必填
mode: --check / --verify / --exec
--confirm / --no-confirm        # exec 前二次确认，批量时 --no-confirm
--methods                       # nargs="*"，多注入点
--sleep 3                       # 验证基准时延
-q/--query "db_name()"          # 取数表达式
--max-len 16  --extract-sleep 1.0
--path  --scheme auto  -t 3  --proxy  --timeout  --delay 0.3
-o  -v  --debug  --no-color  --i-have-authorization
```

## 四、验证判定（时延型）

```python
base_p = send(..., "1")                                    # 基线
inj_p  = send(..., build_injection(method, "verify", args))  # 注入，语法由 INJECT_STYLE 决定
gap = inj_p.delay - base_p.delay
if gap >= sleep * 0.6:  VULN      # 3s 基准 → 差值 ≥1.8s
elif gap >= sleep * 0.3: SUSPECT  # 需递减复核（3s vs 1s 两轮）
else:                    NOVULN
```

**注入语法不许写死在 `do_verify()` 里**：模板用 `INJECT_STYLE` 常量 + `build_injection()` 分流，换漏洞类型只改常量（`mssql` / `mysql` / `java-deser`）。多注入点时逐个测，命中即返回，否则返回最可疑的那个。

单次时延**永远不算证据**。必须"基线 + 注入"成对测，可疑时再来一轮递减。

## 五、summarize() 要求

签名 `summarize(results, mode)`，按模式给不同文案：

- `SAFE>=60% 且 404>=50%` → 资产大概率不对
- `BLOCKED>0` → 有拦截，报告单列，别写不存在
- `SUSPECT>0` → check 档说"网关异常无法判断"，verify 档说"时延未过复核"
- `NOVULN>0` 且 verify → 提示排除范围仅限本次 payload
- `DOWN>=50%` → 查端口/协议/代理
- 命中列表带 `method` 列，多注入点能看出是哪个点中的

## 六、并发与降频

`ThreadPoolExecutor(max_workers=args.threads)`，默认 3；`--delay` 默认 0.3 用于同一目标内多请求之间。靶场可调高，生产别动。

## 七、常见写歪的地方

| 症状 | 正确做法 |
|---|---|
| 把 502/503 判成 SAFE | 判 `SUSPECT`，网关错误不等于无漏洞 |
| 301/302 判 SAFE | 判 `BLOCKED`，被重定向到登录页说明有鉴权挡着 |
| 请求异常吞成 SAFE | `DOWN` / `ERROR`，否则报告全是假阴性 |
| 时延只测一次 | 基线成对测 + 递减复核 |
| 多注入点只报一个结果 | `method` 字段记清是哪个点，逐一测 |
| `Result(base,"REACH",p.code)` 位置传参 | **第三个位置是 `method`，不是 `code`**。一律用关键字 `code=p.code`，否则 CSV 会错列（症状：method 列出现 200、code 列是 0） |
| payload 不编码直接拼 URL | 单引号/空格走 `quote()`，或走 POST body |
| 盲注逐字符取数无 baseline | 每字符都要对比，否则全是噪声 |
