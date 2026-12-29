#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XZ Sentinel 状态导出
fail2ban -> /www/server/sentinel/status.json

为什么需要它：PHP-FPM 禁用了 exec/shell_exec/proc_open，插件调不了
fail2ban-client。只能由 root 侧的定时任务把状态导出成文件，插件读文件。

只读操作，不改变任何封禁状态。
"""
import json
import os
import re
import subprocess
import sys
from datetime import datetime

BASE = os.environ.get("XZ_SENTINEL_BASE", "/www/server/sentinel")
OUT = os.path.join(BASE, "status.json")
F2B = "/usr/bin/fail2ban-client"


def sh(*args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=10)
        return r.stdout if r.returncode == 0 else ""
    except Exception:
        return ""


def num(text, label):
    m = re.search(re.escape(label) + r":\s*(\d+)", text)
    return int(m.group(1)) if m else 0


def main():
    listing = sh(F2B, "status")
    m = re.search(r"Jail list:\s*(.+)", listing)
    if not m:
        print("fail2ban not reachable", file=sys.stderr)
        # 不写文件，保留上一版，避免看板突然清空
        return 1

    names = [x.strip() for x in m.group(1).split(",") if x.strip()]
    jails = []
    for name in names:
        st = sh(F2B, "status", name)
        if not st:
            continue
        ipm = re.search(r"Banned IP list:\s*(.*)", st)
        ips = ipm.group(1).split() if ipm else []
        jails.append({
            "jail": name,
            "failed": num(st, "Currently failed"),
            "total_failed": num(st, "Total failed"),
            "banned": num(st, "Currently banned"),
            "total_banned": num(st, "Total banned"),
            "ips": [ip for ip in ips if ip],
        })

    data = {
        "generated_at": datetime.now().strftime("%Y-%m-%dT%H:%M:%S%z"),
        "jails": jails,
        "total_banned": sum(j["banned"] for j in jails),
    }

    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    print("jails=%d banned=%d" % (len(jails), data["total_banned"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
