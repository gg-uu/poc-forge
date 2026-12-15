#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""公共工具：会话封装、输出、授权闸门。

漏洞脚本统一 from lib.common import ... ，不要在各自目录里重复造轮子。
"""

import argparse
import sys
import time

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning

    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:  # 允许 --check 之外的场景降级
    requests = None

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"


def new_session(proxy=None, timeout=10, headers=None):
    """构造统一会话：忽略证书校验、统一 UA、可选代理。"""
    if requests is None:
        sys.exit("[!] 缺少依赖：pip install requests")
    s = requests.Session()
    s.verify = False
    s.timeout = timeout
    s.headers.update({"User-Agent": UA, "Accept": "*/*"})
    if headers:
        s.headers.update(headers)
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    return s


def normalize(target):
    """把 1.2.3.4 / 1.2.3.4:8080 补成 http(s):// 形式。"""
    target = target.strip().rstrip("/")
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    return target


def ok(msg):
    print(f"[+] {msg}")


def info(msg):
    print(f"[*] {msg}")


def warn(msg):
    print(f"[-] {msg}")


def hit(msg):
    print(f"[!] {msg}")


def require_authorization(args):
    """利用级操作必须显式确认授权，避免手滑打到生产。"""
    if not getattr(args, "i_have_authorization", False):
        sys.exit(
            "[!] 拒绝执行：当前为利用级操作，需显式确认已获书面授权。\n"
            "    确认后追加参数：--i-have-authorization\n"
            "    生产环境请退回 --check / --verify。"
        )


def throttle(delay):
    """降频：靶场可 0，生产环境必须 >= 0.3。"""
    if delay > 0:
        time.sleep(delay)


def base_parser(desc):
    """【已弃用】v1 参数骨架，仅保留兼容。

    新版脚本（POC-0005 起）在各自 poc.py 内实现 build_parser()，参数更全
    （-f 批量、-o 导出、-t 并发、--path、--scheme、--confirm 等），
    不要再用本函数，否则脚本无法接入标准五步流水线。
    """
    p = argparse.ArgumentParser(description=desc)
    p.add_argument("-u", "--url", required=True, help="目标地址，如 http://1.2.3.4:8080")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="仅探测（默认）")
    mode.add_argument("--verify", action="store_true", help="无害验证（DNSLog/sleep）")
    mode.add_argument("--exec", action="store_true", help="执行命令（仅限授权环境）")
    p.add_argument("-c", "--cmd", default="id", help="--exec 时要执行的命令")
    p.add_argument("--dnslog", default="", help="--verify 用的 DNSLog 域名")
    p.add_argument("--proxy", default=None, help="http://127.0.0.1:8080")
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--delay", type=float, default=0.3, help="请求间隔，生产环境勿低于 0.3")
    p.add_argument("--i-have-authorization", action="store_true", help="确认已获授权（利用级必需）")
    return p
