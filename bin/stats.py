#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XZ Sentinel 攻击统计
Nginx access log -> /www/server/sentinel/stats.json（增量解析）

为什么增量：日志 373MB，全量扫一次要十几秒。每 5 分钟跑一次不能重读。
游标记住 inode + offset；日志轮转（inode 变）或截断时自动从头读新文件。

为什么分桶：看板要"今天"和"近 7 天"两个窗口。逐日累加到 state/daily.json，
stats.json 只是它的投影，随时可重建。

分类互斥，优先级从高到低：
  scanner   凭据/配置类路径（与 fail2ban xz-scanner 规则保持一致）
  injection SQLi / 穿越 / RCE / XSS 特征
  login     POST wp-login / xmlrpc
  enumerate 用户枚举
"""
import json
import ipaddress
import os
import re
import sys
from datetime import datetime, timedelta
from urllib.parse import unquote

BASE = os.environ.get("XZ_SENTINEL_BASE", "/www/server/sentinel")
LOG = os.environ.get("XZ_SENTINEL_LOG", "/www/wwwlogs/wordpress.local.log")
OUT = os.path.join(BASE, "stats.json")
PENDING = os.path.join(BASE, "pending.json")
STATE = os.path.join(BASE, "state")
CURSOR = os.path.join(STATE, "cursor.json")
DAILY = os.path.join(STATE, "daily.json")

KEEP_DAYS = 30      # daily.json 保留天数
TOP_IPS = 50        # stats.json 里单日最多列多少个攻击 IP
SUSPECT_MIN = 50    # 404/403 达到这个次数才进"疑似扫描"清单
SUGGEST_BAN_404 = 200  # 404 达到这个次数值得人工看一眼（仅提示，不自动封）
MAX_IPS_PER_DAY = 3000  # 单日最多保留多少个 IP 明细，防止 daily.json 无上限膨胀

# 永远不该被自动封禁的地址。
#
# 2026-11-27 事故：本机用 curl 抓自己的站点（wp post url + curl -H Host），
# 抓到的一批 URL 返回 404，累计 226 次 → 被判成"404 扫描"→ 自动封禁
# 127.0.0.1 → 之后所有本机请求全部 403，wp-cron、健康检查、面板探活全废，
# 而且后台还显示"已生效"。
#
# 教训：自动封禁必须排除"不可能攻击自己的地址"。
#
# 为什么用显式网段而不是 ipaddress 的 is_private：
# Python 的 is_private 把 RFC 5737 文档地址（192.0.2.0/24、198.51.100.0/24、
# 203.0.113.0/24）也算作 private，会把真实的公网扫描者误判成豁免。
# 显式列表更可控，也更容易看懂边界在哪。
NEVER_AUTOBAN_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),      # 回环
    ipaddress.ip_network("0.0.0.0/8"),        # 未指定/本网
    ipaddress.ip_network("10.0.0.0/8"),       # 私有
    ipaddress.ip_network("172.16.0.0/12"),    # 私有
    ipaddress.ip_network("192.168.0.0/16"),   # 私有
    ipaddress.ip_network("169.254.0.0/16"),   # 链路本地
    ipaddress.ip_network("100.64.0.0/10"),    # 运营商 NAT
    ipaddress.ip_network("224.0.0.0/4"),      # 组播
    ipaddress.ip_network("240.0.0.0/4"),      # 保留（含 255.255.255.255）
    ipaddress.ip_network("::1/128"),          # IPv6 回环
    ipaddress.ip_network("::/128"),           # IPv6 未指定
    ipaddress.ip_network("fc00::/7"),         # IPv6 唯一本地
    ipaddress.ip_network("fe80::/10"),        # IPv6 链路本地
    ipaddress.ip_network("ff00::/8"),         # IPv6 组播
]
NEVER_AUTOBAN = True


def is_never_autoban(ip_str):
    """这个 IP 是否属于"永不自动封禁"的保留地址。"""
    if not NEVER_AUTOBAN:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # 解析不了的也跳过，宁可不封
    for net in NEVER_AUTOBAN_NETS:
        if ip.version == net.version and ip in net:
            return True
    return False


def load_self_ips():
    """读 self.txt / XZ_SELF_IPS，与插件侧的 xzs_self_ips() 同口径。"""
    out = set()

    raw = os.environ.get("XZ_SELF_IPS", "")
    for one in raw.split(","):
        one = one.strip()
        if one:
            try:
                out.add(ipaddress.ip_network(one, strict=False))
            except ValueError:
                pass

    path = os.path.join(BASE, "self.txt")
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    out.add(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    pass
    except FileNotFoundError:
        pass

    return out


SELF_NETS = load_self_ips()


def is_self_owned(ip_str):
    """是否命中自己登记的白名单（self.txt / XZ_SELF_IPS）。"""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for net in SELF_NETS:
        if ip in net:
            return True
    return False


def bannable(ip_str):
    """自动封禁前的最终判据。False 表示这个 IP 不该被自动封。"""
    return not (is_never_autoban(ip_str) or is_self_owned(ip_str))

LINE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) '
    r'"(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)

# 与 /etc/fail2ban/filter.d/xz-scanner.conf 同源，改一处要同步另一处
SCANNER_RE = re.compile(
    r'(/\.env|/\.git/|/\.git$|/\.git\?|/\.svn/|/\.aws|/\.ssh/|/\.windsurf/'
    r'|/\.docker/|/\.kube/|mcp_config\.json|/wp-config\.(txt|bak|old|save|swp|zip|tar|gz)'
    r'|/\.htaccess|/\.htpasswd|/backup\.(sql|zip|tar|gz|rar))', re.I)

INJECT_RE = re.compile(
    r'(union[\s+%]+select|information_schema|sleep\(\d|benchmark\('
    r'|\.\./\.\./|/etc/passwd|base64_decode|eval\(|shell_exec'
    r'|<script|javascript:|onerror=|\.\.%2f|\$\{jndi)', re.I)

LOGIN_RE = re.compile(r'^/wp-login\.php', re.I)
XMLRPC_RE = re.compile(r'^/xmlrpc\.php', re.I)
ENUM_RE = re.compile(r'(/wp-json/wp/v2/users|\?author=\d+)', re.I)

# 静态资源不参与判定，直接跳过（站点图多，能省一半以上行）
STATIC_RE = re.compile(r'\.(css|js|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|map|mp4|webm)$', re.I)

# ------------------------------------------------------------------ 爬虫识别
#
# 问题：自动封禁只看 404 次数。正常爬虫抓站时也会碰到失效链接，站点结构调整
# 后一个勤奋的爬虫一天就能攒够 200 次 404 被误封。封掉搜索引擎的后果很难看：
# 收录掉光、站长平台报错，而且自己很难发现。
#
# 但"UA 自称爬虫"完全不可信——把 UA 写成 Googlebot 是零成本的。
# 所以做两层：
#   1. 识别"自称是已知爬虫"的 UA（GOOD_BOT_UA），仅用于展示与打标
#   2. 真正的判据是行为：404 占比。见 analyze_crawler()
#
# 行为判据来自本站真实数据（2026-11-27）：
#   YisouSpider  815 次请求 / 404   2 次 = 0.2%
#   bingbot      167 次请求 / 404   2 次 = 1.2%
#   Baiduspider   49 次请求 / 404   0 次 = 0%
#   Googlebot     38 次请求 / 404   3 次 = 7.9%
#   MJ12bot      105 次请求 / 404  25 次 = 23.8%（质量差的爬虫）
#   扫描器 34.22.147.54  246 次 / 404 238 次 = 96.7%
#   扫描器 34.14.79.235  281 次 / 404 274 次 = 97.5%
#
# 爬虫"要抓到东西"，失败率天然低；扫描器在盲试路径，失败率接近 100%。
# 这条分界比 UA 可靠得多，是自动封禁的主依据。

GOOD_BOT_UA = re.compile(
    r'(googlebot|bingbot|baiduspider|yisouspider|petalbot|applebot'
    r'|duckduckbot|slurp|yandexbot|sogou|360spider|bytespider'
    r'|ahrefsbot|semrushbot|dotbot|exabot|ia_archiver|archive\.org_bot'
    r'|exasearchbot|claudebot|gptbot|ccbot|perplexitybot)', re.I)

# 工具/库 UA：正常爬虫不会用，扫描器与脚本常这么标
TOOL_UA = re.compile(
    r'(curl/|wget/|python-requests|python-urllib|go-http-client|java/'
    r'|libwww|okhttp|axios|node-fetch|scrapy|masscan|nmap|zgrab)', re.I)

# 判定阈值
#
# 阈值按本站真实数据标定：扫描器 96-97%，爬虫 0-24%。中间有大段空白，
# 所以分界取 80%——不是 50%。取 50% 会把"爬虫抓了结构变动的站"误判成
# 扫描（那类爬虫可能到 55-65%），而封掉搜索引擎的代价远大于漏掉几个扫描器。
#
# 宁可漏封，不可错封：漏封只是继续被扫（本来也有 nginx limit_req 兜着），
# 错封搜索引擎要几周后才发现，且恢复看运气。
CRAWLER_MIN_HITS = 30        # 样本太少不下结论
CRAWLER_404_RATIO = 0.80     # 404 占比高于此值才算扫描行为

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def parse_ts(ts):
    """23/Nov/2026:14:55:01 +0800 -> ('2026-11-23', 14)"""
    try:
        d, rest = ts.split("/", 1)
        mon, rest = rest.split("/", 1)
        year = rest[:4]
        h = int(rest[5:7])
        return "%s-%02d-%02d" % (year, MONTHS[mon], int(d)), h
    except Exception:
        return None, 0


def classify(method, path):
    p = unquote(path).lower()
    if SCANNER_RE.search(p):
        return "scanner"
    if INJECT_RE.search(p):
        return "injection"
    if method == "POST" and (LOGIN_RE.match(p) or XMLRPC_RE.match(p)):
        return "login"
    if ENUM_RE.search(p):
        return "enumerate"
    return None


# 自己人：管理员登录后台、用 wp-cli/插件访问也会产生 POST /wp-login.php。
# 老版本把它算成"登录爆破"，每天自己登一次，攻击数就 +1，TOP 来源里挂着自己。
# 白名单两种口径：UA 含自己标记，或 IP 在 XZ_SELF_IPS 里（逗号分隔）。
SELF_UA = os.environ.get("XZ_SELF_UA", "XZSELF").strip().lower()
SELF_IPS = {s.strip() for s in os.environ.get("XZ_SELF_IPS", "").split(",") if s.strip()}


def is_self(ip, ua):
    if SELF_IPS and ip in SELF_IPS:
        return True
    if SELF_UA and SELF_UA in (ua or "").lower():
        return True
    return False


def bot_kind(ua):
    """UA 层面的粗分类：good（自称已知爬虫）/ tool（脚本库）/ None。"""
    s = (ua or "")
    if GOOD_BOT_UA.search(s):
        return "good"
    if TOOL_UA.search(s):
        return "tool"
    return None


def analyze_crawler(ip, stat):
    """
    判断这个 IP 的行为像"正常抓取"还是"扫描"。

    stat 需要：total（总请求数）、s404（404 数）、ua（UA 样本）

    返回 {kind, ratio, note}：
      kind = crawler  → 正常抓取，不该自动封
      kind = scanner  → 扫描，可以封
      kind = unknown  → 拿不准，不自动封（宁缺勿滥）

    判据优先级：
      1. 404 占比 > 80%  → scanner（无论 UA 写什么）
      2. UA 是已知爬虫且占比不算高 → crawler
      3. UA 是工具/库 → scanner（curl/python-requests 抓站不像人）
      4. 其余 → unknown，交给人工
    """
    total = int(stat.get("total", 0))
    n404 = int(stat.get("s404", 0))
    ua = stat.get("ua", "")

    if total < CRAWLER_MIN_HITS:
        return {"kind": "unknown", "ratio": 0.0,
                "note": "样本不足（%d 次请求）" % total}

    ratio = n404 / total if total else 0.0

    # 1. 失败率极高 → 无论 UA 自称什么都当扫描
    if ratio > CRAWLER_404_RATIO:
        return {"kind": "scanner", "ratio": ratio,
                "note": "扫描（404 占比 %.0f%%）" % (ratio * 100)}

    kind = bot_kind(ua)

    # 2. 自称知名爬虫、失败率不高 → 正常抓取
    if kind == "good":
        return {"kind": "crawler", "ratio": ratio,
                "note": "爬虫（%s，404 占比 %.0f%%）" % (ua[:32], ratio * 100)}

    # 3. 工具/库 UA：抓站但失败率不算高，仍按扫描处理（人不会用 curl 抓全站）
    if kind == "tool":
        return {"kind": "scanner", "ratio": ratio,
                "note": "脚本抓取（%s，404 占比 %.0f%%）" % (ua[:24], ratio * 100)}

    # 4. 普通浏览器 UA、失败率不高 → 不清不楚，交人工
    return {"kind": "unknown", "ratio": ratio,
            "note": "404 占比 %.0f%%，非已知爬虫，不自动封" % (ratio * 100)}


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_json(path, data, mode=0o644):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def empty_day():
    return {"requests": 0, "attacks": 0, "cats": {}, "hours": [0] * 24, "ips": {},
            "status": {}, "throttled": 0, "suspects": {},
            # 每 IP 的总请求数与 UA 样本：判"404 占比"需要分母，
            # 判"是不是声称自己是爬虫"需要 UA。
            "ip_total": {}}


def bump(d, key, n=1):
    d[key] = d.get(key, 0) + n


def main():
    os.makedirs(STATE, exist_ok=True)
    daily = load_json(DAILY, {})
    cursor = load_json(CURSOR, {})

    try:
        st = os.stat(LOG)
    except OSError as e:
        print("log not readable: %s" % e, file=sys.stderr)
        return 1

    # 轮转或截断则重头读
    if cursor.get("inode") == st.st_ino and cursor.get("offset", 0) <= st.st_size:
        offset = cursor.get("offset", 0)
    else:
        offset = 0

    cutoff = (datetime.now() - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    scanned = 0
    hits = 0

    with open(LOG, "rb") as f:
        f.seek(offset)
        for raw in f:
            scanned += 1
            if not raw.strip():
                continue
            try:
                line = raw.decode("utf-8", "ignore").rstrip("\n")
            except Exception:
                continue
            m = LINE_RE.match(line)
            if not m:
                continue

            day, hour = parse_ts(m.group("ts"))
            if not day:
                continue

            # 历史行照读（推进游标），但不入桶
            if day < cutoff:
                continue

            ip = m.group("ip")
            path = m.group("path")
            status = m.group("status")

            bucket = daily.setdefault(day, empty_day())
            # 兼容旧版 daily.json：缺的键补上
            for k, v in empty_day().items():
                bucket.setdefault(k, v)
            bucket["requests"] += 1

            # 每个 IP 的总请求数与 UA 样本，用于区分爬虫与扫描器。
            # 只记 suspects 的计数不够——判"404 占比"需要分母（总请求数）。
            ua = m.group("ua")
            tr = bucket.setdefault("ip_total", {})
            rec = tr.get(ip)
            if not rec:
                rec = {"total": 0, "ua": ""}
                tr[ip] = rec
            rec["total"] += 1
            if not rec["ua"] and ua and ua != "-":
                rec["ua"] = ua[:120]

            # 状态码分布：4xx 洪水是路径扫描的主信号，429/503 是 limit_req 在起作用
            bump(bucket["status"], status)
            if status in ("429", "503"):
                bucket["throttled"] += 1

            if STATIC_RE.search(unquote(path)):
                continue

            cat = classify(m.group("method"), path)
            if not cat:
                # 没命中分类，但 404/403 密集也是扫描特征，先记进 suspects 计数
                if status in ("404", "403"):
                    s = bucket["suspects"].get(ip)
                    if not s:
                        s = {"n": 0, "s404": 0, "s403": 0, "s429": 0}
                        bucket["suspects"][ip] = s
                    s["n"] += 1
                    if status == "404":
                        s["s404"] += 1
                    elif status == "403":
                        s["s403"] += 1
                continue

            # 自己人的登录/枚举不计入攻击，但仍计入 requests
            if cat in ("login", "enumerate") and is_self(ip, m.group("ua")):
                bucket.setdefault("self_skipped", 0)
                bucket["self_skipped"] += 1
                continue

            hits += 1
            bucket["attacks"] += 1
            bucket["cats"][cat] = bucket["cats"].get(cat, 0) + 1
            if 0 <= hour < 24:
                bucket["hours"][hour] += 1

            ent = bucket["ips"].get(ip)
            if not ent:
                ent = {"n": 0, "cats": [], "first": "", "last": "", "ua": ""}
                bucket["ips"][ip] = ent
            ent["n"] += 1
            if cat not in ent["cats"]:
                ent["cats"].append(cat)
            hms = m.group("ts")[12:20]
            if not ent["first"]:
                ent["first"] = hms
            ent["last"] = hms
            if not ent["ua"] and m.group("ua") != "-":
                ent["ua"] = m.group("ua")[:120]

        new_offset = f.tell()

    for d in list(daily):
        if d < cutoff:
            del daily[d]

    # 每天只留攻击次数最多的 MAX_IPS_PER_DAY 个 IP 明细。
    # 老版本每个 IP 都留下、TOP_IPS 只在输出时截断，30 天下来 daily.json
    # 能到几十 MB，而且每 5 分钟全量重写一次。
    for day, b in daily.items():
        ips = b.get("ips") or {}
        if len(ips) > MAX_IPS_PER_DAY:
            keep = sorted(ips.items(), key=lambda kv: -kv[1]["n"])[:MAX_IPS_PER_DAY]
            b["ips"] = dict(keep)
        sus = b.get("suspects") or {}
        if len(sus) > MAX_IPS_PER_DAY:
            b["suspects"] = dict(
                sorted(sus.items(), key=lambda kv: -kv[1]["n"])[:MAX_IPS_PER_DAY])
        # ip_total 每行都写，不裁剪会比 suspects 涨得更快
        tot = b.get("ip_total") or {}
        if len(tot) > MAX_IPS_PER_DAY:
            b["ip_total"] = dict(
                sorted(tot.items(), key=lambda kv: -kv[1]["total"])[:MAX_IPS_PER_DAY])

    save_json(DAILY, daily)
    save_json(CURSOR, {"path": LOG, "inode": st.st_ino, "offset": new_offset})

    today = datetime.now().strftime("%Y-%m-%d")
    tb = daily.get(today, empty_day())

    top = sorted(tb["ips"].items(), key=lambda kv: -kv[1]["n"])[:TOP_IPS]
    trend = []
    for d in sorted(daily)[-7:]:
        b = daily[d]
        trend.append({"date": d, "requests": b["requests"], "attacks": b["attacks"]})

    # 疑似扫描：只靠 404/403 洪水识别、没命中分类规则的 IP。
    # 这是"路径扫描"里占比最大的一类（扫 ?p=123、/random-string），
    # 老版本完全看不见。阈值取 SUSPECT_404 次/天，避免误报。
    #
    # 保留地址（回环/内网/自己登记的 IP）仍然列出来——本机抓自己的站确实是
    # 404 洪水，看清它有价值；但标记 exempt，且绝不进自动封禁。
    suspects = []
    for ip, s in sorted(tb["suspects"].items(), key=lambda kv: -kv[1]["n"])[:TOP_IPS]:
        if s["n"] < SUSPECT_MIN:
            continue
        exempt = not bannable(ip)

        # 补上判爬虫需要的分母与 UA
        tr = (tb.get("ip_total") or {}).get(ip) or {}
        stat = dict(s)
        stat["total"] = tr.get("total", 0)
        stat["ua"] = tr.get("ua", "")
        verdict = analyze_crawler(ip, stat)

        suspects.append({
            "ip": ip, "n": s["n"], "s404": s.get("s404", 0),
            "s403": s.get("s403", 0), "cats": ["scan404"],
            "exempt": exempt,
            "total": stat["total"],
            "ratio": round(verdict["ratio"], 3),
            # crawler / scanner / unknown —— 面板据此决定要不要给封禁按钮
            "kind": verdict["kind"],
            "note": verdict["note"],
            "ua": stat["ua"][:60],
        })

    # 本机不再自动封禁（v0.6.0 起）。
    #
    # 分工变了：攻击检测交给腾讯云主机安全，本插件只负责"把检测结果落地成
    # 封禁"。本机这套 404 洪水分析继续跑，但它只产出面板上的"疑似扫描"表，
    # 不再写 pending.json、不再自己决定封谁。
    #
    # 为什么撤掉：两套检测并行时，判据不一致会互相打脸——腾讯云没报的
    # 本机报了（48 小时内 pending.json 攒了 2 条，全部来自本机 404 计数），
    # 而这些 404 里混着爬虫、被 CDN 改写过的资源请求、以及站点自己的抓取任务。
    # 出了 127.0.0.1 那次事故之后，结论很清楚：本机检测的误判代价远高于收益。
    #
    # 保留的是可读性：suspects 里每条都带 kind（scanner/crawler/unknown）与
    # ratio，管理员看到可疑的行，自己在面板上点封禁 —— 决策留给人。
    #
    # SUGGEST_BAN_404 只是"这条值得人工看一眼"的建议线，不产生任何封禁。
    would_ban = []
    for s in suspects:
        if s["s404"] < SUGGEST_BAN_404:
            continue
        if not bannable(s["ip"]):
            continue
        if s["kind"] != "scanner":
            continue
        would_ban.append(s["ip"])
    if would_ban:
        print("suggest manual ban (404 scanner, not auto-applied): %s"
              % ", ".join(would_ban), file=sys.stderr)

    # 状态码只留前几档，避免 stats.json 膨胀
    st_keys = sorted(tb["status"].items(), key=lambda kv: -kv[1])[:12]

    stats = {
        "generated_at": datetime.now().strftime("%Y-%m-%dT%H:%M:%S%z"),
        "log_size": st.st_size,
        "today": {
            "date": today,
            "requests": tb["requests"],
            "attacks": tb["attacks"],
            "cats": tb["cats"],
            "hours": tb["hours"],
            "status": dict(st_keys),
            "throttled": tb.get("throttled", 0),
            "ips": [
                {"ip": ip, "n": v["n"], "cats": v["cats"],
                 "first": v["first"], "last": v["last"], "ua": v["ua"]}
                for ip, v in top
            ],
            "suspects": suspects,
        },
        "trend": trend,
    }
    save_json(OUT, stats)
    print("scanned=%d hits=%d offset=%d" % (scanned, hits, new_offset))
    return 0


if __name__ == "__main__":
    sys.exit(main())
