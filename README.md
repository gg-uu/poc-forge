# poc-forge

LD-POC 的 POC 生产流水线 skill + 配套骨架：漏洞文章 → 字段抽取 → 目录归位 → `poc.py` → 本地 mock 自测 → 五步批量流水线 → 台账。

## 目录结构

- `.workbuddy/skills/poc-forge/`：POC 生产 SOP skill 及字段/脚本范式参考
- `_template/`：单个漏洞 PoC 的脚手架（`poc.py`、`_mock_server.py`、报告模板 `README.md`）
- `lib/common.py`：公共工具（会话封装、输出、授权闸门）
- `tools/`：`new_poc.py` 建目录、`filter_targets.py` 过滤状态、`add_ledger.py` 记台账

## 标准五步流水线

```bash
python poc.py -f targets.txt --check -t 3 -o check.csv
python ../../tools/filter_targets.py check.csv --status REACH -o reach.txt
python poc.py -f reach.txt --verify --sleep 3 -t 3 -o verify.csv
python ../../tools/filter_targets.py verify.csv --status VULN -o vuln.txt
python poc.py -f vuln.txt --exec -q "db_name()" --i-have-authorization

使用边界
--verify / --exec 仅限已获授权的测试目标；--exec 需显式追加 --i-have-authorization。
本仓库只含脚本骨架与模板，不包含任何目标数据、凭据或执行结果。
