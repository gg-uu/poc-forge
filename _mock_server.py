#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本地桩：给 poc.py 做无目标自测，标准库实现，不引第三方。

用法：
    python _mock_server.py                       # 200 可达 + 时延可注入
    python _mock_server.py --mode 404            # 路径不存在
    python _mock_server.py --mode 403            # 被拦截
    python _mock_server.py --mode 502            # 网关异常
    python _mock_server.py --no-delay            # 可达但注入无效（应判 NOVULN）

六个自测场景（配合 poc.py 跑）：
    1 ok         --check   -> REACH
    2 404        --check   -> SAFE
    3 403        --check   -> BLOCKED
    4 502        --check   -> SUSPECT
    5 ok         --verify  -> VULN   （请求里带 WAITFOR DELAY '0:0:N' 会真的睡 N 秒）
    6 --no-delay --verify  -> NOVULN
"""

import argparse
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

WAIT = re.compile(r"WAITFOR\s+DELAY\s+'0:0:(\d+)'", re.I)

ARGS = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self, code, body=b"ok"):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path != ARGS.path:
            return self._respond(404, b"not found")

        mode = ARGS.mode
        if mode == "404":
            return self._respond(404, b"not found")
        if mode == "403":
            return self._respond(403, b"forbidden")
        if mode == "502":
            return self._respond(502, b"bad gateway")

        if not ARGS.no_delay:
            # 请求里的引号/冒号会被 URL 编码，必须先解码再匹配，否则永远睡不了
            m = WAIT.search(unquote_plus(self.path))
            if m:
                time.sleep(int(m.group(1)))     # 模拟时间盲注成功

        self._respond(200, b"ok")

    def log_message(self, fmt, *a):
        print(f"[mock] {self.address_string()} {fmt % a}")


def main():
    global ARGS
    p = argparse.ArgumentParser(description="poc.py 本地桩")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--path", default="/TODO/path", help="必须与 poc.py 的 ENDPOINT 一致")
    p.add_argument("--mode", choices=["ok", "404", "403", "502"], default="ok")
    p.add_argument("--no-delay", action="store_true", help="注入不生效，用于验证 NOVULN 判定")
    ARGS = p.parse_args()

    srv = ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler)
    print(f"[mock] http://127.0.0.1:{ARGS.port}{ARGS.path} mode={ARGS.mode} "
          f"delay={'off' if ARGS.no_delay else 'on'}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[mock] 已停止")


if __name__ == "__main__":
    main()
