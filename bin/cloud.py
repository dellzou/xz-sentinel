#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
腾讯云主机安全 → 本地封禁名单（cloud.json）

为什么有这个文件
----------------
腾讯云主机安全能检测网络攻击（CCE/CS 的网络攻击告警），但它只负责"报告"，
不负责"阻断"——控制台里 192 条告警全部停在「待处理」，受攻击的 80/8090/8443
端口照旧被扫。这个脚本把"检测结果"翻译成 nginx 能执行的东西，补上最后一公里。

两条取数路径
------------
1) --pull      直接调腾讯云 API（DescribeAttackEvents），全自动，零手工
2) --import    解析控制台导出的 xlsx / csv / txt，适合没配密钥时先落地一批
3) 都不给       扫描 cloud-inbox/ 目录，把放进去的导出文件全部导入后清空

输出
----
$BASE/cloud.json  —— 按 IP 合并后的告警集合，export.sh 把它当第四个封禁来源
                     （manual.txt / admin.json / pending.json / cloud.json）

只用标准库：服务器上没有 openpyxl，xlsx 用 zipfile + ElementTree 解析；
没有 tencentcloud SDK，TC3-HMAC-SHA256 自己签。
"""

from __future__ import print_function

import argparse
import glob
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime

BASE = os.environ.get("XZ_SENTINEL_BASE", "/www/server/sentinel")
OUT = os.path.join(BASE, "cloud.json")
INBOX = os.path.join(BASE, "cloud-inbox")

# 告警保留天数：最后一次攻击在此之内的 IP 继续封，更早的自动淘汰。
# 为什么不永久保留：IP 会被运营商回收，60 天前扫过你一次的地址
# 现在可能是某个正常用户；而 deny.conf 无限增长也会拖慢 reload。
# 默认 90 天：腾讯云控制台能翻到的最早告警大致就在这个量级，
# 给少了会把"这个 IP 半年前打过我"的历史一进门就淘汰掉。
#
# 重要：这个值是"数据集属性"，不是"单次命令参数"。
# 一旦 cloud.json 里记下了 keep_days，后续不带 --keep-days 的运行就沿用文件里的值，
# 而不是退回默认值 —— 否则定时器（cloud.py --auto，不带参数）每 30 分钟就会
# 用默认窗口把用 90 天导入的数据重新裁一刀，实测 178 个 IP 会被砍成 91 个。
KEEP_DAYS = int(os.environ.get("XZ_CLOUD_KEEP_DAYS", "90"))
KEEP_DAYS_LOCKED = os.environ.get("XZ_CLOUD_KEEP_DAYS") is not None

# cloud.json 结构版本。
# 1 = 只存按 IP 聚合过的结果（次数无法再拆开，重复导入必然翻倍）
# 2 = 额外存 records：每条告警事件的身份指纹 + 自己的次数
#
# 为什么必须升级：腾讯云导出的 xlsx 是"当前筛选条件的完整快照"，不是增量。
# 第二次导出一张包含旧告警的表时，旧代码会把它当成新数据再累加一遍
# （实测 176.65.144.71 从 359 变成 787、同一张表导两次 2336 变 4672）。
# 有了 records 就能做到：同一事件只算一次；同一事件再次出现时以新表的次数为准。
SCHEMA = 2

# 拉取上限：一页 100 条，最多翻 30 页（3000 条），防止第一次跑在历史数据上打转
MAX_PAGES = 30
API_HOST = "cwp.tencentcloudapi.com"
API_SERVICE = "cwp"
API_VERSION = "2018-02-28"

# 保留地址永不自动封（与 stats.py / export.sh 同口径，这里是第三道）。
# 注意不能用 ipaddress 的 is_private：它把 RFC5737 文档地址也算 private。
NEVER_AUTOBAN_NETS = [
    "127.0.0.0/8", "0.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "224.0.0.0/4", "240.0.0.0/4",
    "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8",
]
NEVER_NETS = [ipaddress.ip_network(n) for n in NEVER_AUTOBAN_NETS]


def log(msg):
    print(msg, file=sys.stderr)


# ------------------------------------------------------------------ 公共工具

def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def save_json(path, data):
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, mode=0o755, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def self_nets():
    """self.txt 里的自身白名单。"""
    out = []
    try:
        with open(os.path.join(BASE, "self.txt"), encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    out.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    pass
    except (FileNotFoundError, OSError):
        pass
    return out


def is_reserved(net):
    for r in NEVER_NETS:
        if net.version == r.version and net.subnet_of(r):
            return True
    return False


def hits_self(net, selfs):
    for s in selfs:
        if net.version != s.version:
            continue
        if net.subnet_of(s) or s.subnet_of(net):
            return True
    return False


def bannable(ip, selfs):
    """返回 (bool, 原因)。"""
    try:
        net = ipaddress.ip_network(str(ip).strip(), strict=False)
    except ValueError:
        return False, "格式不正确"
    if net.version == 4 and net.prefixlen < 8:
        return False, "网段过宽"
    if net.version == 6 and net.prefixlen < 32:
        return False, "网段过宽"
    if is_reserved(net):
        return False, "保留地址"
    if hits_self(net, selfs):
        return False, "命中自身白名单"
    return True, ""


def parse_time(s):
    """把各种时间写法统一成 datetime；解析不了返回 None。"""
    s = str(s or "").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S",
                "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(s[:19] if len(s) >= 19 else s, fmt)
        except ValueError:
            continue
    return None


# ------------------------------------------------------------------ xlsx / csv 解析

NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def _col_index(ref):
    m = re.match(r"([A-Z]+)", ref or "")
    if not m:
        return 0
    n = 0
    for ch in m.group(1):
        n = n * 26 + (ord(ch) - 64)
    return n - 1


def read_xlsx(path):
    """返回行列表（每行是字符串数组）。只依赖标准库。"""
    z = zipfile.ZipFile(path)
    # 找第一张工作表：优先 workbook.xml.rels 里的 rId1，退回 sheet1.xml
    target = "xl/worksheets/sheet1.xml"
    try:
        wb = ET.fromstring(z.read("xl/workbook.xml"))
        sheets = wb.iter(NS + "sheet")
        first = next(sheets, None)
        if first is not None:
            rid = first.get("{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id")
            rels = ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))
            for r in rels:
                if r.get("Id") == rid:
                    t = r.get("Target").lstrip("/")
                    target = t if t.startswith("xl/") else "xl/" + t
                    break
    except (KeyError, ET.ParseError):
        pass

    root = ET.fromstring(z.read(target))
    rows = []
    for row in root.iter(NS + "row"):
        cells = {}
        for c in row.iter(NS + "c"):
            t = c.get("t")
            if t == "inlineStr":
                node = c.find(NS + "is")
                txt = "".join(x.text or "" for x in node.iter(NS + "t")) if node is not None else ""
            else:
                v = c.find(NS + "v")
                txt = v.text if v is not None else ""
            cells[_col_index(c.get("r"))] = (txt or "").strip()
        if cells:
            rows.append([cells.get(i, "") for i in range(max(cells) + 1)])
    return rows


def read_csv(path):
    import csv
    with open(path, encoding="utf-8-sig", newline="") as f:
        return [row for row in csv.reader(f)]


def read_txt(path):
    """纯 IP 列表：一行一个，允许 # 注释与逗号分隔。"""
    rows = [["来源IP"]]
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            for token in re.split(r"[,\s]+", line.split("#", 1)[0].strip()):
                if token:
                    rows.append([token])
    return rows


# 表头别名。控制台导出的列名固定，但顺序/新增列都可能有变，按名字找最稳。
HEADER_MAP = {
    "ip": ["来源ip", "srcip", "attackip", "攻击来源ip", "ip"],
    "port": ["目标端口", "dstport", "port", "被攻击端口"],
    "vuln": ["漏洞名称", "vulname", "漏洞", "攻击类型"],
    "location": ["地址", "location", "归属地", "来源地"],
    "type": ["攻击状态", "type", "状态"],
    "time": ["攻击时间", "attacktime", "mergetime", "时间"],
    "count": ["攻击次数", "count", "次数"],
    "status": ["处理状态", "status"],
}


def map_rows(rows):
    """把表格行映射成事件列表。认不出表头就当成纯 IP 列表。"""
    if not rows:
        return []

    header = [str(h).strip().lower() for h in rows[0]]
    idx = {}
    for key, names in HEADER_MAP.items():
        for i, h in enumerate(header):
            if h in names:
                idx[key] = i
                break

    if "ip" not in idx:
        # 表头认不出来：退化成"每行第一个像 IP 的字段"
        out = []
        for row in rows:
            for cell in row:
                if re.match(r"^[0-9a-fA-F:.]{3,45}$", str(cell).strip()):
                    try:
                        ipaddress.ip_address(str(cell).strip())
                    except ValueError:
                        continue
                    out.append({"ip": str(cell).strip()})
                    break
        return out

    def cell(row, key):
        i = idx.get(key)
        if i is None or i >= len(row):
            return ""
        return str(row[i]).strip()

    out = []
    for row in rows[1:]:
        ip = cell(row, "ip")
        if not ip:
            continue
        out.append({
            "ip": ip,
            "port": cell(row, "port"),
            "vuln": cell(row, "vuln"),
            "location": cell(row, "location"),
            "type": cell(row, "type"),
            "time": cell(row, "time"),
            "count": cell(row, "count"),
            "status": cell(row, "status"),
        })
    return out


def read_any(path):
    low = path.lower()
    if low.endswith(".xlsx") or low.endswith(".xlsm"):
        return map_rows(read_xlsx(path))
    if low.endswith(".csv"):
        return map_rows(read_csv(path))
    return map_rows(read_txt(path))


# ------------------------------------------------------------------ 腾讯云 API

def _hmac(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def api_call(secret_id, secret_key, action, payload, token=None, timeout=20):
    """TC3-HMAC-SHA256 签名 + POST，返回解析后的 Response 字典。"""
    ts = int(time.time())
    date = time.strftime("%Y-%m-%d", time.gmtime(ts))
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)

    headers = {
        "content-type": "application/json; charset=utf-8",
        "host": API_HOST,
        "x-tc-action": action.lower(),
    }
    if token:
        headers["x-tc-token"] = token

    signed_keys = sorted(headers)
    canonical_headers = "".join("%s:%s\n" % (k, headers[k].strip()) for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    hashed_payload = hashlib.sha256(body.encode("utf-8")).hexdigest()
    canonical_request = "\n".join([
        "POST", "/", "", canonical_headers, signed_headers, hashed_payload,
    ])

    scope = "%s/%s/tc3_request" % (date, API_SERVICE)
    string_to_sign = "\n".join([
        "TC3-HMAC-SHA256", str(ts), scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    k_date = _hmac(("TC3" + secret_key).encode("utf-8"), date)
    k_service = _hmac(k_date, API_SERVICE)
    k_signing = _hmac(k_service, "tc3_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    headers["Authorization"] = (
        "TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s"
        % (secret_id, scope, signed_headers, signature)
    )
    headers["X-TC-Timestamp"] = str(ts)
    headers["X-TC-Version"] = API_VERSION

    req = urllib.request.Request(
        "https://" + API_HOST, data=body.encode("utf-8"), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        raise RuntimeError("HTTP %s: %s" % (e.code, raw[:400]))
    except urllib.error.URLError as e:
        raise RuntimeError("网络不可达: %s" % e)

    r = data.get("Response", {})
    if "Error" in r:
        err = r["Error"]
        raise RuntimeError("%s: %s" % (err.get("Code", "?"), err.get("Message", "?")))
    return r


def find_credentials():
    """按 环境变量 → cloud-cred.json 的顺序找密钥。"""
    sid = os.environ.get("TENCENTCLOUD_SECRET_ID") or os.environ.get("TENCENT_SECRET_ID")
    skey = os.environ.get("TENCENTCLOUD_SECRET_KEY") or os.environ.get("TENCENT_SECRET_KEY")
    if sid and skey:
        return sid, skey, os.environ.get("TENCENTCLOUD_TOKEN") or os.environ.get("TENCENT_TOKEN")

    path = os.path.join(BASE, "cloud-cred.json")
    d = load_json(path, {})
    if isinstance(d, dict) and d.get("secret_id") and d.get("secret_key"):
        return d["secret_id"], d["secret_key"], d.get("token")
    return None, None, None


def pull_events(status_filter=0):
    """翻页拉全部告警。status_filter=0 只拉待处理；None 表示全部。"""
    sid, skey, token = find_credentials()
    if not sid:
        raise RuntimeError(
            "未配置密钥。二选一：\n"
            "  export TENCENTCLOUD_SECRET_ID=... TENCENTCLOUD_SECRET_KEY=...\n"
            "  或写 %s/cloud-cred.json：{\"secret_id\":\"...\",\"secret_key\":\"...\"}"
            % BASE
        )

    events = []
    for page in range(MAX_PAGES):
        payload = {"Limit": 100, "Offset": page * 100}
        filters = []
        if status_filter is not None:
            filters.append({"Name": "Status", "Values": [str(status_filter)]})
        if filters:
            payload["Filters"] = filters

        r = api_call(sid, skey, "DescribeAttackEvents", payload, token)
        batch = r.get("List") or []
        total = int(r.get("TotalCount") or 0)
        for e in batch:
            extra = e.get("MachineExtraInfo") or {}
            events.append({
                "ip": e.get("SrcIP", ""),
                "port": e.get("DstPort", ""),
                "vuln": e.get("VulName", ""),
                "location": e.get("Location", ""),
                "type": "攻击成功" if int(e.get("Type") or 0) == 1 else "尝试攻击",
                "time": e.get("MergeTime", ""),
                "count": e.get("Count", ""),
                "status": str(e.get("Status", "")),
                "host": extra.get("HostName", ""),
            })
        log("  第 %d 页拿到 %d 条（累计 %d / 共 %d）" % (page + 1, len(batch), len(events), total))
        if not batch or len(events) >= total:
            break

    return events


# ------------------------------------------------------------------ 合并与落盘

def fp_of(ip, port, vuln, tm):
    """事件身份指纹：IP + 端口 + 漏洞 + 攻击时间。

    腾讯云导出的每一行就是"某 IP 在某个时刻用某个手法打过某个端口"，
    这四元组天然唯一，用它去重比按 IP 累加诚实得多。
    """
    raw = "|".join([str(ip or ""), str(port or ""), str(vuln or ""), str(tm or "")])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def merge(existing, new_events, selfs):
    """按事件指纹合并，返回 (events, records, stats)。

    语义（v0.6.1 起）：
      - 同一事件（IP+端口+漏洞+时间）再次出现 → 以这次的次数为准，不累加。
        腾讯云导出是"当前筛选条件的完整快照"，旧表的次数本来就包含在新表里，
        累加会把 359 变成 787。
      - 新出现的事件 → 追加。
      - 老版本（schema 1）只存了按 IP 聚合的结果、拆不出事件指纹：
        新数据里出现过的 IP 以新数据为准（该 IP 的旧聚合值丢弃），
        没出现过的保留旧聚合值。这样既不重复计数，也不会把历史 IP 一次全丢。
    """
    skipped = {}
    recs = {}       # fp -> record
    legacy = {}     # ip -> 旧版聚合事件（仅 schema 1 的数据）

    old_records = existing.get("records") or []
    for r in old_records:
        if isinstance(r, dict) and r.get("fp"):
            recs[r["fp"]] = dict(r)

    if not old_records:
        for ev in existing.get("events") or []:
            ip = str(ev.get("ip") or "").strip()
            if ip:
                legacy[ip] = dict(ev)

    def add(ev):
        raw = str(ev.get("ip") or "").strip()
        ok, why = bannable(raw, selfs)
        if not ok:
            return why
        try:
            net = ipaddress.ip_network(raw, strict=False)
            # 单个地址去掉 /32、/128，面板和 deny.conf 里都更干净
            if net.prefixlen == net.max_prefixlen:
                ip = str(net.network_address)
            else:
                ip = str(net)
        except ValueError:
            return "格式不正确"

        try:
            cnt = int(str(ev.get("count") or 0).strip() or 0)
        except ValueError:
            cnt = 0
        tm = parse_time(ev.get("time"))
        rec = {
            "fp": fp_of(ip, ev.get("port"), ev.get("vuln"),
                        tm.strftime("%Y-%m-%d %H:%M:%S") if tm else ""),
            "ip": ip,
            "port": str(ev.get("port") or "").strip(),
            "vuln": str(ev.get("vuln") or "").strip(),
            "time": tm.strftime("%Y-%m-%d %H:%M:%S") if tm else "",
            "count": cnt,
            "location": str(ev.get("location") or "").strip(),
            "type": str(ev.get("type") or "").strip(),
        }
        recs[rec["fp"]] = rec          # 快照语义：同一事件以这次为准
        legacy.pop(ip, None)           # 这个 IP 已有精确事件，旧聚合别再算一遍
        return None

    for ev in new_events:
        why = add(ev)
        if why:
            skipped[why] = skipped.get(why, 0) + 1

    # 淘汰太久没再出现的
    cutoff = time.time() - KEEP_DAYS * 86400
    dropped = 0
    kept = {}
    for fp, r in recs.items():
        tm = parse_time(r.get("time"))
        if tm is not None and tm.timestamp() < cutoff:
            dropped += 1
            continue
        kept[fp] = r
    recs = kept

    for ip in list(legacy):
        ev = legacy[ip]
        tm = parse_time(ev.get("last")) or parse_time(ev.get("first"))
        if tm is not None and tm.timestamp() < cutoff:
            legacy.pop(ip)
            dropped += 1

    # 聚合成面板要的形状（events 是投影，records 才是事实来源）
    by_ip = {}

    def bucket(ip):
        e = by_ip.get(ip)
        if e is None:
            e = by_ip[ip] = {
                "ip": ip, "count": 0, "first": "", "last": "",
                "ports": [], "vulns": [], "location": "", "type": "",
                "source": "cloud",
            }
        return e

    for r in recs.values():
        e = bucket(r["ip"])
        e["count"] += r["count"]
        if r["time"]:
            if not e["first"] or r["time"] < e["first"]:
                e["first"] = r["time"]
            if not e["last"] or r["time"] > e["last"]:
                e["last"] = r["time"]
        if r["port"]:
            e["ports"].append(r["port"])
        if r["vuln"]:
            e["vulns"].append(r["vuln"])
        if not e["location"] and r["location"]:
            e["location"] = r["location"]

    for ip, ev in legacy.items():
        if ip in by_ip:
            continue
        e = bucket(ip)
        e["count"] = int(ev.get("count") or 0)
        e["first"] = str(ev.get("first") or "")
        e["last"] = str(ev.get("last") or "")
        e["ports"] = list(ev.get("ports") or [])
        e["vulns"] = list(ev.get("vulns") or [])
        e["location"] = str(ev.get("location") or "")
        e["type"] = str(ev.get("type") or "")

    for e in by_ip.values():
        e["ports"] = sorted(set(e["ports"]))
        e["vulns"] = sorted(set(e["vulns"]))

    events = sorted(by_ip.values(), key=lambda x: (-x["count"], x["ip"]))
    records = sorted(recs.values(), key=lambda x: (x["ip"], x["time"], x["fp"]))
    return events, records, {
        "skipped": skipped,
        "expired": dropped,
        "total_input": len(new_events),
        "records": len(records),
        "legacy": len(legacy),
    }


def reason_of(ev):
    bits = []
    if ev.get("count"):
        bits.append("攻击 %d 次" % ev["count"])
    if ev.get("vulns"):
        bits.append("、".join(ev["vulns"][:2]))
    if ev.get("ports"):
        bits.append("端口 " + "/".join(ev["ports"][:3]))
    if ev.get("last"):
        bits.append("最近 " + ev["last"][:10])
    return "腾讯云：" + "，".join(bits) if bits else "腾讯云主机安全告警"


def main():
    global BASE, OUT, INBOX, KEEP_DAYS

    ap = argparse.ArgumentParser(description="腾讯云主机安全告警 → cloud.json")
    ap.add_argument("--import", dest="import_path", metavar="FILE",
                    help="导入控制台导出的 xlsx / csv / txt")
    ap.add_argument("--pull", action="store_true", help="调 API 拉取（需密钥）")
    ap.add_argument("--auto", action="store_true",
                    help="定时器用：先导入 cloud-inbox/，有密钥再拉一次 API")
    ap.add_argument("--all-status", action="store_true",
                    help="--pull 时连已处理的告警一起拉（默认只拉待处理）")
    ap.add_argument("--keep-days", type=int, default=None,
                    help="告警保留天数，默认 %d（首次回填历史可给 90/180）" % KEEP_DAYS)
    ap.add_argument("--dry-run", action="store_true", help="只打印，不写文件")
    ap.add_argument("--base", default=None, help="数据目录，默认 /www/server/sentinel")
    args = ap.parse_args()

    if args.base:
        BASE = args.base.rstrip("/")
    OUT = os.path.join(BASE, "cloud.json")
    INBOX = os.path.join(BASE, "cloud-inbox")

    selfs = self_nets()
    existing = load_json(OUT, {})
    if isinstance(existing, list):
        existing = {"events": existing}
    old_events = existing.get("events") or []
    old_schema = existing.get("schema") or 1

    # 保留期的取值顺序：--keep-days > 环境变量 > cloud.json 里记着的 > 默认。
    # 把文件里的值排在默认之前，是为了让定时器的空跑不会悄悄缩小窗口。
    if args.keep_days:
        KEEP_DAYS = args.keep_days
    elif not KEEP_DAYS_LOCKED:
        try:
            file_keep = int(existing.get("keep_days") or 0)
        except (TypeError, ValueError):
            file_keep = 0
        if file_keep > 0:
            KEEP_DAYS = file_keep

    new_events = []
    sources = []

    def take_inbox():
        """扫收件目录，导入全部文件。返回成功导入的文件名列表。"""
        done = []
        files = sorted(
            [p for p in glob.glob(os.path.join(INBOX, "*"))
             if os.path.isfile(p) and not os.path.basename(p).startswith(".")]
        )
        for p in files:
            try:
                got = read_any(p)
            except Exception as e:
                log("  跳过 %s：%s" % (os.path.basename(p), e))
                continue
            print("导入 %s：%d 条" % (os.path.basename(p), len(got)))
            new_events.extend(got)
            sources.append(os.path.basename(p))
            done.append(os.path.basename(p))
        return done

    def take_web():
        """读网页导入暂存（web-cloud.json，www 就地写）的事件明细。

        刻意只读不清空：merge() 按事件指纹 fp 幂等 upsert，同一事件多次合并
        次数不会累加；若 root 清空而 PHP 正在写，反而会产生丢数据的竞态。
        解封由 unban-ignore.json 在下发层过滤，不依赖删除这里的历史记录。
        """
        p = os.path.join(BASE, "web-cloud.json")
        try:
            with open(p, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return 0
        recs = d.get("records") if isinstance(d, dict) else None
        if not isinstance(recs, list) or not recs:
            return 0
        new_events.extend(recs)
        if "web-import" not in sources:
            sources.append("web-import")
        return len(recs)

    if args.import_path:
        if not os.path.isfile(args.import_path):
            log("找不到文件：%s" % args.import_path)
            return 2
        got = read_any(args.import_path)
        print("导入 %s：%d 条" % (os.path.basename(args.import_path), len(got)))
        new_events.extend(got)
        sources.append(os.path.basename(args.import_path))
    elif args.pull or args.auto:
        # --auto：先收收件目录（有人手工丢了导出文件），再试 API。
        # API 拉不动不算失败——没配密钥是常态，靠导入也能工作。
        if args.auto:
            take_inbox()
            nw = take_web()
            if nw:
                print("网页导入暂存：%d 条事件并入归档" % nw)
        if args.pull or args.auto:
            sid, _, _ = find_credentials()
            if sid:
                try:
                    got = pull_events(None if args.all_status else 0)
                    print("API 拉取：%d 条" % len(got))
                    new_events.extend(got)
                    sources.append("api")
                except RuntimeError as e:
                    if args.pull:
                        log("拉取失败：%s" % e)
                        return 3
                    log("API 拉取失败（继续用导入数据）：%s" % e)
            elif args.pull:
                log("拉取失败：未配置腾讯云密钥（环境变量或 %s/cloud-cred.json）" % BASE)
                return 3
            else:
                log("未配置腾讯云密钥，本轮只处理收件目录")
        if not new_events:
            print("没有新告警（收件目录空、API 未配置或未返回数据）")
    else:
        files = take_inbox()
        nweb = take_web()
        if nweb:
            print("网页导入暂存：%d 条事件并入归档" % nweb)
        if not files and not nweb:
            print("收件目录为空：%s" % INBOX)
            print("把控制台导出的 xlsx 放进去，或直接用 --import FILE / --pull")
            return 0

    events, records, stats = merge(existing, new_events, selfs)

    if stats["skipped"]:
        print("跳过：%s" % "，".join("%s %d 条" % (k, v) for k, v in stats["skipped"].items()))
    if stats["expired"]:
        print("淘汰（超过 %d 天未再出现）：%d 条" % (KEEP_DAYS, stats["expired"]))
    if stats["legacy"]:
        log("注意：%d 个 IP 只有旧版聚合数据（无事件明细），本次未被覆盖的按原值保留"
            % stats["legacy"])
    if old_schema < SCHEMA and stats["records"]:
        log("已从 schema %d 升级到 %d：本次起同一告警重复导入不再累加次数" % (old_schema, SCHEMA))

    # source 是"这份数据从哪来"的历史记录，空跑（收件目录空、没配密钥）时
    # 不该把它抹成 none —— 那会让面板上一会儿有来源一会儿没来源。
    if sources:
        src_text = ",".join(sources)
    else:
        src_text = str(existing.get("source") or "") or "none"

    payload = {
        "schema": SCHEMA,
        "updated_at": int(time.time()),
        "updated_human": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": src_text,
        "keep_days": KEEP_DAYS,
        "events": events,
        "records": records,
    }

    print("合并后 %d 个来源 IP，合计 %d 次攻击"
          % (len(events), sum(e["count"] for e in events)))
    for e in events[:10]:
        print("  %-16s %5d 次  %s" % (e["ip"], e["count"], reason_of(e)))

    if args.dry_run:
        print("（--dry-run，未写入 %s）" % OUT)
        return 0

    save_json(OUT, payload)
    print("已写入 %s" % OUT)

    # 导入成功的文件挪到 processed/，避免每轮重复扫描（"api" 不是文件，跳过）
    if not args.import_path:
        moved = [n for n in sources if n != "api"]
        if moved:
            done = os.path.join(INBOX, "processed")
            os.makedirs(done, exist_ok=True)
            for name in moved:
                src = os.path.join(INBOX, name)
                if os.path.isfile(src):
                    shutil.move(src, os.path.join(done, name))

    return 0


if __name__ == "__main__":
    sys.exit(main())
