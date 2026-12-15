# <漏洞名称>

| 项 | 内容 |
|---|---|
| 编号 | POC-XXXX（由 `tools/add_ledger.py` 生成后回填） |
| 分类 | <产品线，如 NC漏洞> |
| 产品 / 组件 | |
| 漏洞类型 | 反序列化 / 命令执行 / SQL注入 / 文件上传 / 越权 / SSRF / 未授权访问 |
| 影响版本 | `待核实` 就写这两个字，别猜 |
| 前置条件 | 是否需登录、端口可达性、是否需特定配置开关 |
| 状态 | 待分析 / 分析中 / 已复现 / 已验证 / 已归档 / 不可达 |
| 复现环境 | 版本号、镜像来源、端口 |
| 参考 | 公告 / 补丁 / 分析文章链接（标注来源优先级） |

## 一、漏洞成因

（关键代码片段 + 数据流：入口 -> 可控点 -> 危险函数）

## 二、复现步骤

1. 
2. 
3. 

## 三、验证结论

- 检测方式：DNSLog / 时延 / 回显 / 报错
- 结论：
- 证据：`evidence/xxx.png`

## 四、脚本用法

单目标调试：

```bash
python poc.py -u http://target:port --check
python poc.py -u http://target:port --verify --sleep 3 -v
python poc.py -u http://target:port --exec -q "id" --i-have-authorization
```

本地自测（无需真实目标）：

```bash
python _mock_server.py --port 8080 --mode ok
python poc.py -u 127.0.0.1:8080 --check
```

标准五步流水线（批量）：

```bash
python poc.py -f targets.txt --check -t 3 -o check.csv
python ../../tools/filter_targets.py check.csv --status REACH -o reach.txt
python poc.py -f reach.txt --verify --sleep 3 -t 3 -o verify.csv
python ../../tools/filter_targets.py verify.csv --status VULN -o vuln.txt
python poc.py -f vuln.txt --exec -q "db_name()" --i-have-authorization
```

## 五、修复建议

（升级版本 / 过滤 / WAF 规则 / 缓解措施）

## 六、待核实清单

- [ ] 影响版本范围
- [ ] 端点真实路径（网关前缀 / 大小写）
- [ ] 是否需要登录态
- [ ] 后端类型（决定 payload 语法）
