#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从 poc.py 导出的结果 CSV 里筛目标，生成下一轮的目标列表。

为什么必须用 csv 模块而不是 cut/awk：note、snippet 列里带逗号（如
`endpoint[raw=HTTP 302, ;Servicelogin=HTTP 403]`），按逗号切列会整体错位。
另外 poc.py 导出的 csv 带 UTF-8 BOM，读取必须用 utf-8-sig，否则第一个
列名变成 \\ufefftarget，取值直接 KeyError。

用法：
    # 看这份结果里有哪些状态、各多少个
    python tools/filter_targets.py check.csv

    # 筛出 REACH 目标，写进 reach.txt
    python tools/filter_targets.py check.csv --status REACH -o reach.txt

    # 多个状态一起要
    python tools/filter_targets.py check.csv --status REACH SUSPECT -o next.txt

    # 反向：剔除已确认 404 的
    python tools/filter_targets.py check.csv --exclude SAFE -o todo.txt

    # 直接喂给下一轮（不落盘）
    python tools/filter_targets.py check.csv --status REACH -o - | sed 's/^/ /'
"""
import argparse
import csv
import sys
from collections import Counter

# poc.py 的 Result 状态全集，用于提示拼写错误
# NOVULN 是畅捷通 T+ 那个脚本引入的扩展状态：可达、payload 已送达、实测无时延。
# 它和 SAFE（仅 404）不是一回事，筛的时候别混。
KNOWN = ("VULN", "SUSPECT", "REACH", "BLOCKED", "NOVULN", "SAFE", "DOWN", "ERROR")


def load(path):
    """读结果 CSV，返回 (字段名列表, 行列表)。兼容 BOM 和大小写列名。"""
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fields = [x.strip() for x in (reader.fieldnames or [])]
        rows = []
        for r in reader:
            # 列名统一小写去空格，容忍不同版本导出的差异
            rows.append({(k or "").strip(): (v or "").strip() for k, v in r.items()})
    return fields, rows


def pickup(rows, allow=None, deny=None, dedup=True):
    """按 status 筛选 target。allow/deny 都是大写状态集合。"""
    out, seen = [], set()
    for r in rows:
        status = (r.get("status") or "").upper()
        target = r.get("target") or ""
        if not target:
            continue
        if allow is not None and status not in allow:
            continue
        if deny is not None and status in deny:
            continue
        if dedup:
            if target in seen:
                continue
            seen.add(target)
        out.append(target)
    return out


def main():
    ap = argparse.ArgumentParser(
        description="从 poc.py 结果 CSV 中按 status 筛出目标，生成下一轮 targets.txt",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""状态语义提醒（写报告前必看）：
  VULN     时延复核通过，确认存在注入
  SUSPECT  无法判定（基线慢 / 502 网关 / payload 超时），不等于不存在
  BLOCKED  被 301/302/401/403 拦截，不代表没洞，是「有东西挡着」
  REACH    路径可达，未验证是否有洞
  NOVULN   可达且已实测无时延（仅限 verify 档），≠ 404
  SAFE     仅指确认 404
  DOWN     连不上
除 VULN 外，任何状态都不能写成「不存在此漏洞」。""")
    ap.add_argument("csv", help="poc.py -o 导出的结果文件")
    ap.add_argument("--status", nargs="+", metavar="ST",
                    help=f"保留这些状态，可多选，如 --status REACH SUSPECT。可选：{' '.join(KNOWN)}")
    ap.add_argument("--exclude", nargs="+", metavar="ST",
                    help="剔除这些状态，与 --status 互斥")
    ap.add_argument("-o", "--out", default="-",
                    help="输出文件，默认 - 表示打到标准输出")
    ap.add_argument("--keep-dup", action="store_true", help="保留重复目标（默认按顺序去重）")
    ap.add_argument("--count", action="store_true", help="只打印统计，不输出目标")
    args = ap.parse_args()

    if args.status and args.exclude:
        sys.exit("[!] --status 与 --exclude 只能二选一")

    # 校验状态拼写，别让 --status REAH 静默筛出 0 个
    for name, vals in (("--status", args.status), ("--exclude", args.exclude)):
        if not vals:
            continue
        for v in vals:
            if v.upper() not in KNOWN:
                print(f"[!] {name} 里的 {v} 不是已知状态，可选：{' '.join(KNOWN)}",
                      file=sys.stderr)
                sys.exit(1)

    try:
        _, rows = load(args.csv)
    except FileNotFoundError:
        sys.exit(f"[!] 找不到文件：{args.csv}")
    except UnicodeDecodeError:
        sys.exit(f"[!] {args.csv} 编码不是 UTF-8，先转码再跑")

    if not rows:
        sys.exit(f"[!] {args.csv} 里没有数据行")

    # 先无条件打一份分布，方便对照着选 --status
    dist = Counter((r.get("status") or "?").upper() for r in rows)
    print(f"[i] {args.csv}: {len(rows)} 行", file=sys.stderr)
    for st, n in sorted(dist.items(), key=lambda x: (-x[1], x[0])):
        print(f"      {st:<8}{n:>4}", file=sys.stderr)

    # 只给 csv 不给条件时，意图是「看看里面有什么」，不该哗啦吐 97 行目标
    if args.count or (not args.status and not args.exclude):
        if not args.count:
            print("[i] 未指定 --status / --exclude，仅显示分布。"
                  "如要看全部目标请显式加 --status（或 --exclude 某个状态）",
                  file=sys.stderr)
        return

    allow = {s.upper() for s in args.status} if args.status else None
    deny = {s.upper() for s in args.exclude} if args.exclude else None
    picked = pickup(rows, allow, deny, dedup=not args.keep_dup)

    if not picked:
        print("[!] 没有目标符合条件", file=sys.stderr)
        return

    text = "\n".join(picked) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
        print(f"[i] 共 {len(picked)} 个目标（标准输出）", file=sys.stderr)
    else:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print(f"[+] 共 {len(picked)} 个目标 -> {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
