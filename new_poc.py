#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""新建漏洞目录：从 _template 复制骨架，避免每次手搓漏文件。

用法：
  python tools/new_poc.py --category "NC漏洞" --name "用友NC-BshServlet-命令执行"
"""

import argparse
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TPL = ROOT / "_template"


def main():
    p = argparse.ArgumentParser(description="按规范生成漏洞目录")
    p.add_argument("--category", required=True, help='分类目录，如 "NC漏洞"')
    p.add_argument("--name", required=True, help="漏洞目录名：<产品><组件>-<漏洞类型>")
    args = p.parse_args()

    if not TPL.exists():
        raise SystemExit(f"[!] 模板目录缺失：{TPL}")

    cat_dir = ROOT / args.category
    dst = cat_dir / args.name
    if dst.exists():
        raise SystemExit(f"[!] 已存在：{dst}")

    cat_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(TPL, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache"))

    # 模板里的占位名替换成实际漏洞名
    readme = dst / "README.md"
    readme.write_text(
        readme.read_text(encoding="utf-8").replace("<漏洞名称>", args.name),
        encoding="utf-8",
    )

    (dst / "notes.md").write_text(f"# {args.name} 调试笔记\n\n", encoding="utf-8")
    (dst / "payload").mkdir(exist_ok=True)
    (dst / "evidence").mkdir(exist_ok=True)

    # 新分类没索引就自动建一个，避免"分类裸奔"
    idx = cat_dir / "README.md"
    if not idx.exists():
        idx.write_text(
            f"# {args.category}\n\n"
            f"该产品线漏洞分类目录。\n\n"
            f"## 索引\n\n"
            f"| 编号 | 漏洞 | 类型 | 状态 |\n|---|---|---|---|\n"
            f"| 待补 | [{args.name}](./{args.name}/) |  | 分析中 |\n\n"
            f"## 新增方式\n\n"
            f"```bash\n"
            f'python tools/new_poc.py --category "{args.category}" --name "<产品><组件>-<漏洞类型>"\n'
            f"```\n",
            encoding="utf-8",
        )
        print(f"    [+] 已建分类索引：{idx.relative_to(ROOT)}（记得回填编号与类型）")

    print(f"[+] 已创建：{dst}")
    print("    下一步：填 README 表格 -> 写 poc.py -> mock 自测 -> 补 notes.md")
    print(f"    收尾：{args.category}/README.md 加索引 + tools/add_ledger.py 记台账")


if __name__ == "__main__":
    main()
