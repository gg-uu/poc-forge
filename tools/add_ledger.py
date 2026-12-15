#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""向 漏洞台账.csv 追加一行，自动编号、自动转义，避免手工追加导致错列。

用法：
    python tools/add_ledger.py --category "OA漏洞" --name "泛微E-cology10-xxx-命令执行" \
        --product "泛微 E-cology10 / xxx" --type "命令执行" \
        --precondition "接口未鉴权；后端可达" --verify "命令回显" \
        --note "脚本就绪；mock 6/6；待授权复现"

    python tools/add_ledger.py ... --dry-run      # 只预览不写入

留空的字段一律写 `待核实`，不要编。
"""

import argparse
import csv
import os
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "漏洞台账.csv"
EMPTY = "待核实"


def load():
    if not LEDGER.exists():
        sys.exit(f"[!] 台账不存在：{LEDGER}")
    with LEDGER.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
        f.seek(0)
        header = next(csv.reader(f))
    return header, rows


def next_id(rows):
    nums = []
    for r in rows:
        v = (r.get("编号") or "").strip()
        if v.upper().startswith("POC-"):
            try:
                nums.append(int(v.split("-")[1]))
            except ValueError:
                pass
    return f"POC-{(max(nums) + 1) if nums else 1:04d}"


def main():
    p = argparse.ArgumentParser(description="追加一行漏洞台账")
    p.add_argument("--category", required=True, help='分类，如 "OA漏洞"（目录必须已存在）')
    p.add_argument("--name", required=True, help="漏洞名称（与目录名一致）")
    p.add_argument("--product", default=EMPTY, help="产品 / 组件")
    p.add_argument("--type", default=EMPTY, help="漏洞类型")
    p.add_argument("--version", default=EMPTY, help="影响版本")
    p.add_argument("--precondition", default=EMPTY, help="前置条件")
    p.add_argument("--verify", default=EMPTY, help="验证方式")
    p.add_argument("--status", default="分析中", help="台账状态，默认 分析中")
    p.add_argument("--env", default="待搭建", help="复现环境")
    p.add_argument("--evidence", default="待补充", help="证据")
    p.add_argument("--script", default="poc.py", help="脚本")
    p.add_argument("--note", default="", help="备注（可含逗号，会自动转义）")
    p.add_argument("--dry-run", action="store_true", help="只预览，不写文件")
    args = p.parse_args()

    if not (ROOT / args.category).is_dir():
        sys.exit(f"[!] 分类目录不存在：{args.category}（先建分类 + README 索引）")

    header, rows = load()
    row = {
        "编号": next_id(rows),
        "分类": args.category,
        "漏洞名称": args.name,
        "产品/组件": args.product,
        "漏洞类型": args.type,
        "影响版本": args.version,
        "前置条件": args.precondition,
        "验证方式": args.verify,
        "状态": args.status,
        "复现环境": args.env,
        "证据": args.evidence,
        "脚本": args.script,
        "更新日期": date.today().isoformat(),
        "备注": args.note,
    }

    missing = [k for k in header if k not in row]
    if missing:
        sys.exit(f"[!] 台账新增了未知列，请先补代码：{missing}")

    print(f"[+] {row['编号']} | {args.category} | {args.name}")
    print(f"    版本={row['影响版本']}  前置={row['前置条件']}  状态={row['状态']}")

    if args.dry_run:
        print("[i] --dry-run，未写入")
        return

    rows.append(row)
    tmp = LEDGER.with_suffix(".csv.tmp")
    with tmp.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=header, quoting=csv.QUOTE_MINIMAL)
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, LEDGER)     # 原子替换，写坏了不会留下半个台账
    print(f"[+] 已写入 {LEDGER.name}（共 {len(rows)} 条）")


if __name__ == "__main__":
    main()
