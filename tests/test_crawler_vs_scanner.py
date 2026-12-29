#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
爬虫 vs 扫描器的区分测试。

背景：自动封禁只看 404 次数，正常爬虫在失效链接多的站点上会被误封。
封掉搜索引擎的后果（收录掉光、站长平台报错）往往要几周后才发现。

判据用本站真实数据标定（2026-11-27）：
  爬虫 404 占比 0-24%
  扫描器 404 占比 96-97%
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATS = os.path.join(HERE, "bin", "stats.py")
TODAY = datetime.now().strftime("%d/%b/%Y")

fail = 0


def ok(c, label, got=""):
    global fail
    if c:
        print("  PASS  " + label)
    else:
        print("  FAIL  " + label + "  got=" + repr(got))
        fail += 1


def L(ip, path, status, ua):
    return ('%s - - [%s:12:00:00 +0800] "GET %s HTTP/1.1" %s 0 "-" "%s"'
            % (ip, TODAY, path, status, ua))


UA_GOOGLE = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
UA_BING = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
UA_YISO = "YisouSpider"
UA_CURL = "curl/8.4.0"
UA_SCANNER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0"
UA_FAKE_GOOGLE = UA_GOOGLE  # 攻击者伪装成 Googlebot

tmp = tempfile.mkdtemp(prefix="xzs-bot-")
base = os.path.join(tmp, "sentinel")
os.makedirs(os.path.join(base, "state"), exist_ok=True)
log = os.path.join(tmp, "access.log")

lines = []

# A. 正常 Googlebot：抓 300 页，60 个 404（20%，超过 SUSPECT_MIN=50）
#    占比低 → 应判 crawler，不进自动封禁
for i in range(240):
    lines.append(L("66.249.66.1", "/post-%d/" % i, "200", UA_GOOGLE))
for i in range(60):
    lines.append(L("66.249.66.1", "/gone-%d/" % i, "404", UA_GOOGLE))

# B. 勤奋的爬虫：抓 400 次，其中 220 次 404（超过阈值 200）
#    但 404 占比 55% —— 正好在分界线上，验证边界行为
for i in range(180):
    lines.append(L("66.249.66.2", "/ok-%d/" % i, "200", UA_BING))
for i in range(220):
    lines.append(L("66.249.66.2", "/dead-%d/" % i, "404", UA_BING))

# C. 健康爬虫但 404 很多：400 次请求里 260 次 404（65%）
#    占比超过 50%，应判为 scanner（行为不像正常抓取）
for i in range(140):
    lines.append(L("66.249.66.3", "/live-%d/" % i, "200", UA_YISO))
for i in range(260):
    lines.append(L("66.249.66.3", "/404-%d/" % i, "404", UA_YISO))

# D. 真扫描器：260 次请求全是 404，但路径是中性的（不命中 SCANNER_RE），
#    专门验证"404 洪水"这条判据本身
for i in range(260):
    lines.append(L("203.0.113.200", "/random-%d" % i, "404", UA_SCANNER))

# E. 伪装成 Googlebot 的扫描器：260 次 404，UA 是 Googlebot
for i in range(260):
    lines.append(L("203.0.113.201", "/wp-config%d.bak" % i, "404", UA_FAKE_GOOGLE))

# F. curl 扫描：250 次 404
for i in range(250):
    lines.append(L("203.0.113.202", "/nope-%d" % i, "404", UA_CURL))

with open(log, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

env = dict(os.environ)
env["XZ_SENTINEL_BASE"] = base
env["XZ_SENTINEL_LOG"] = log

r = subprocess.run([sys.executable, STATS], env=env, capture_output=True,
                   text=True, encoding="utf-8", errors="replace")
print(r.stdout.strip())
if r.stderr.strip():
    print("stderr:", r.stderr.strip()[:600])

stats = json.load(open(os.path.join(base, "stats.json"), encoding="utf-8"))
sus = {s["ip"]: s for s in (stats["today"].get("suspects") or [])}

# v0.6.0：本机不再自动封禁，pending.json 不该出现。
# 判定结果仍然重要——它决定面板上这一行标什么、要不要给封禁按钮。
ok(not os.path.exists(os.path.join(base, "pending.json")),
   "不再写 pending.json（本机不做自动封禁）")

print("\n各 IP 判定:")
for ip in sorted(sus):
    s = sus[ip]
    print("  %-16s kind=%-8s 404=%-4s 总=%-4s 占比=%3.0f%%  %s"
          % (ip, s["kind"], s["s404"], s["total"], s["ratio"] * 100, s["note"][:40]))

print("\n=== 断言 ===")
ok(sus.get("66.249.66.1", {}).get("kind") == "crawler",
   "正常 Googlebot 判为 crawler", sus.get("66.249.66.1", {}).get("kind"))

ok(sus.get("66.249.66.2", {}).get("kind") == "crawler",
   "占比 55% 的 bingbot 仍判 crawler（80% 分界内）", sus.get("66.249.66.2", {}).get("kind"))

ok(sus.get("66.249.66.3", {}).get("kind") == "crawler",
   "占比 65% 的 YisouSpider 仍判 crawler", sus.get("66.249.66.3", {}).get("kind"))

ok(sus.get("203.0.113.200", {}).get("kind") == "scanner", "真扫描器判 scanner",
   sus.get("203.0.113.200", {}).get("kind"))
ok(sus.get("203.0.113.201", {}).get("kind") == "scanner",
   "伪装成 Googlebot 的扫描器仍判 scanner（UA 不可信）",
   sus.get("203.0.113.201", {}).get("kind"))
ok(sus.get("203.0.113.202", {}).get("kind") == "scanner", "curl 扫描器判 scanner",
   sus.get("203.0.113.202", {}).get("kind"))

# 关键：豁免没有放松到"UA 是爬虫就不管"
ok(sus.get("203.0.113.201", {}).get("s404") == 260,
   "伪装者的 404 计数正确", sus.get("203.0.113.201", {}).get("s404"))

# 爬虫不该被标成 scanner —— 面板据此决定是否显示封禁按钮，
# 标错就是引导管理员封掉搜索引擎。
for bot in ("66.249.66.1", "66.249.66.2", "66.249.66.3"):
    ok(sus.get(bot, {}).get("kind") != "scanner",
       "%s 不会被引导成可封对象" % bot, sus.get(bot, {}).get("kind"))

shutil.rmtree(tmp, ignore_errors=True)
print()
print("全部通过" if fail == 0 else "有 %d 项失败" % fail)
sys.exit(0 if fail == 0 else 1)
