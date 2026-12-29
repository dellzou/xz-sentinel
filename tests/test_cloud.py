#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cloud.py 测试：腾讯云告警 → cloud.json。

重点验证：
  1. 三列/多列顺序变化、中英文表头都能认（列序变了不会错位把端口当 IP）
  2. 保留地址、内网、自身白名单一律不进 cloud.json
  3. 同一 IP 跨行累积（192 行合并成 106 个 IP，次数要相加）
  4. KEEP_DAYS 淘汰，但不误杀刚进来的老数据
  5. 收件目录导入后挪到 processed/，不会每轮重复累加
  6. 纯 IP 的 txt、csv 也能导入
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD = os.path.join(HERE, "bin", "cloud.py")
PY = sys.executable

# Windows 控制台默认 GBK，打印断言细节会炸在 UnicodeEncodeError 上
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except AttributeError:
    pass

fail = 0


def ok(c, label, got=""):
    global fail
    if c:
        print("  PASS  " + label)
    else:
        print("  FAIL  " + label + "  got=" + repr(got))
        fail += 1


def run(base, *args):
    cmd = [PY, CLOUD, "--base", base] + list(args)
    # Windows 下子进程默认按 GBK 写管道，中文断言会拿到替换字符；
    # 统一成 UTF-8，测试才和 Linux 上跑出一样的结果。
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env)


def load(base):
    p = os.path.join(base, "cloud.json")
    if not os.path.exists(p):
        return {}
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def fresh():
    tmp = tempfile.mkdtemp(prefix="xzs-cloud-")
    base = os.path.join(tmp, "sentinel")
    os.makedirs(os.path.join(base, "state"), exist_ok=True)
    return tmp, base


def write(base, name, text):
    with open(os.path.join(base, name), "w", encoding="utf-8") as f:
        f.write(text)


print("=== 1. csv 导入：中英文表头都要认 ===")
tmp, base = fresh()
write(base, "a.csv",
      "来源IP,目标端口,漏洞名称,攻击时间,攻击次数,处理状态\n"
      "203.0.113.7,80,Laravel 信息泄露,2026-11-20 10:00:00,12,待处理\n"
      "203.0.113.8,8090,ThinkPHP RCE,2026-11-21 11:00:00,3,待处理\n")
r = run(base, "--import", os.path.join(base, "a.csv"))
d = load(base)
ok(r.returncode == 0, "退出码 0", r.returncode)
ok(len(d.get("events", [])) == 2, "两个 IP", d.get("events"))
by = {e["ip"]: e for e in d.get("events", [])}
ok(by.get("203.0.113.7", {}).get("count") == 12, "次数列认对", by.get("203.0.113.7"))
ok(by.get("203.0.113.8", {}).get("ports") == ["8090"], "端口列认对", by.get("203.0.113.8"))
ok("ThinkPHP RCE" in (by.get("203.0.113.8", {}).get("vulns") or []),
   "漏洞名列认对", by.get("203.0.113.8"))
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 2. 列顺序打乱也不能错位 ===")
tmp, base = fresh()
write(base, "b.csv",
      "攻击次数,处理状态,来源IP,目标端口\n"
      "5,待处理,203.0.113.20,443\n")
run(base, "--import", os.path.join(base, "b.csv"))
ev = (load(base).get("events") or [{}])[0]
ok(ev.get("ip") == "203.0.113.20", "IP 取自正确的列，没有拿到计数字段", ev)
ok(ev.get("count") == 5, "次数取自正确的列", ev)
ok(ev.get("ports") == ["443"], "端口取自正确的列", ev)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 3. 同 IP 多行累积，次数相加 ===")
tmp, base = fresh()
write(base, "c.csv",
      "来源IP,攻击次数,目标端口\n"
      "203.0.113.30,10,80\n"
      "203.0.113.30,25,8090\n"
      "203.0.113.31,7,80\n")
run(base, "--import", os.path.join(base, "c.csv"))
d = load(base)
by = {e["ip"]: e for e in d.get("events", [])}
ok(len(by) == 2, "合并成 2 个 IP", list(by))
ok(by["203.0.113.30"]["count"] == 35, "次数相加 10+25=35", by["203.0.113.30"]["count"])
ok(by["203.0.113.30"]["ports"] == ["80", "8090"], "端口去重合并",
   by["203.0.113.30"]["ports"])
ok(d["events"][0]["ip"] == "203.0.113.30", "按次数降序，最多的排第一",
   [e["ip"] for e in d["events"]])
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 4. 保留地址 / 内网 / 自身白名单一律不进 ===")
tmp, base = fresh()
write(base, "self.txt", "203.0.113.10\n# 注释行\n")
write(base, "d.csv",
      "来源IP,攻击次数\n"
      "127.0.0.1,9\n"
      "10.0.0.9,9\n"
      "192.168.1.5,9\n"
      "::1,9\n"
      "203.0.113.10,9\n"
      "203.0.113.40,9\n")
r = run(base, "--import", os.path.join(base, "d.csv"))
d = load(base)
ips = [e["ip"] for e in d.get("events", [])]
ok(ips == ["203.0.113.40"], "只留下正常公网 IP", ips)
ok("跳过" in r.stdout, "跑掉的条数有提示", r.stdout)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 5. 纯 IP 的 txt 也能导入 ===")
tmp, base = fresh()
write(base, "e.txt", "203.0.113.50\n# 这是注释\n\n203.0.113.51\n")
run(base, "--import", os.path.join(base, "e.txt"))
ips = sorted(e["ip"] for e in load(base).get("events", []))
ok(ips == ["203.0.113.50", "203.0.113.51"], "txt 两行两个 IP", ips)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 6. 同一份数据导两次：次数不变（快照语义，不是累加） ===")
tmp, base = fresh()
write(base, "f.csv", "来源IP,攻击次数,攻击时间\n203.0.113.60,10,2026-11-20 10:00:00\n")
run(base, "--import", os.path.join(base, "f.csv"))
run(base, "--import", os.path.join(base, "f.csv"))
run(base, "--import", os.path.join(base, "f.csv"))
d = load(base)
cnt = d["events"][0]["count"]
ok(cnt == 10, "导三次仍是 10，不再翻倍", cnt)
ok(len(d.get("records") or []) == 1, "records 里只有一条事件", len(d.get("records") or []))
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 7. keep-days 淘汰过期告警 ===")
tmp, base = fresh()
write(base, "g.csv",
      "来源IP,攻击次数,攻击时间\n"
      "203.0.113.70,5,2020-01-01 00:00:00\n"
      "203.0.113.71,5,2038-01-01 00:00:00\n")
run(base, "--import", os.path.join(base, "g.csv"), "--keep-days", "30")
ips = [e["ip"] for e in load(base).get("events", [])]
ok("203.0.113.70" not in ips, "6 年前的告警被淘汰", ips)
ok("203.0.113.71" in ips, "未过期的保留", ips)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 8. 收件目录：导入后挪到 processed/，不会重复累加 ===")
tmp, base = fresh()
inbox = os.path.join(base, "cloud-inbox")
os.makedirs(inbox)
with open(os.path.join(inbox, "h.csv"), "w", encoding="utf-8") as f:
    f.write("来源IP,攻击次数,攻击时间\n203.0.113.80,10,2026-11-20 10:00:00\n")
r1 = run(base)
ok("导入" in r1.stdout, "第一次扫到收件目录里的文件", r1.stdout)
ok(os.path.exists(os.path.join(inbox, "processed", "h.csv")),
   "文件已挪到 processed/", os.listdir(inbox))
r2 = run(base)
cnt = (load(base)["events"])[0]["count"]
ok(cnt == 10, "第二次不再重复累加", cnt)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 9. --auto 没有密钥不算失败 ===")
tmp, base = fresh()
os.makedirs(os.path.join(base, "cloud-inbox"))
r = run(base, "--auto")
ok(r.returncode == 0, "--auto 无密钥退出码 0（定时器不该天天报红）", r.returncode)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 10. --pull 没有密钥必须失败，别让人以为在拉 ===")
tmp, base = fresh()
r = run(base, "--pull")
ok(r.returncode != 0, "--pull 无密钥退出码非 0", r.returncode)
ok("密钥" in (r.stdout + r.stderr), "提示缺密钥", r.stdout + r.stderr)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 11. --dry-run 不写文件 ===")
tmp, base = fresh()
write(base, "i.csv", "来源IP,攻击次数\n203.0.113.90,1\n")
run(base, "--import", os.path.join(base, "i.csv"), "--dry-run")
ok(not os.path.exists(os.path.join(base, "cloud.json")), "dry-run 未生成 cloud.json")
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 12. 表头认不出来时退化：每行第一个 IP 字段 ===")
tmp, base = fresh()
write(base, "j.csv", "foo,bar\nxyz,203.0.113.100\n")
run(base, "--import", os.path.join(base, "j.csv"))
ips = [e["ip"] for e in load(base).get("events", [])]
ok(ips == ["203.0.113.100"], "退化解析拿到 IP", ips)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 13. 新表是累计快照：旧表 + 新表不能重复计数 ===")
# 真实现场：先导 10 月的导出（含事件 A），再导 11 月的导出（A 原样在里面 + 新增 B）。
# 旧代码会得 A+B+A，本组保证 A 只算一次、且以新表次数为准。
tmp, base = fresh()
write(base, "old.csv",
      "来源IP,攻击次数,目标端口,攻击时间\n"
      "203.0.113.110,10,80,2026-10-20 10:00:00\n")
write(base, "new.csv",
      "来源IP,攻击次数,目标端口,攻击时间\n"
      "203.0.113.110,15,80,2026-10-20 10:00:00\n"
      "203.0.113.110,3,8090,2026-11-20 10:00:00\n"
      "203.0.113.111,7,80,2026-11-21 10:00:00\n")
run(base, "--import", os.path.join(base, "old.csv"))
run(base, "--import", os.path.join(base, "new.csv"))
by = {e["ip"]: e for e in load(base)["events"]}
ok(by["203.0.113.110"]["count"] == 18,
   "A 事件以新表为准（15）再加 B（3）=18，不是 10+15+3", by["203.0.113.110"]["count"])
ok(by["203.0.113.111"]["count"] == 7, "新事件正常累入", by["203.0.113.111"]["count"])
ok(by["203.0.113.110"]["ports"] == ["80", "8090"], "端口合并去重",
   by["203.0.113.110"]["ports"])
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 14. 定时器空跑不许缩小保留窗口 ===")
# 现场事故：--keep-days 90 导进去 178 个 IP，之后 cloud.py --auto 不带参数，
# 默认窗口把数据重新裁一刀，178 个变成 91 个——已下发的封禁会莫名其妙消失。
tmp, base = fresh()
os.makedirs(os.path.join(base, "cloud-inbox"))
rows = ["来源IP,攻击次数,攻击时间"]
# 用相对今天的日期，避免测试写死日期过几个月后自然跨过 90 天窗口
d60 = time.strftime("%Y-%m-%d 10:00:00", time.localtime(time.time() - 60 * 86400))
d10 = time.strftime("%Y-%m-%d 10:00:00", time.localtime(time.time() - 10 * 86400))
for i in range(5):                      # 60 天前：45 天窗口外、90 天窗口内
    rows.append("203.0.113.%d,4,%s" % (120 + i, d60))
for i in range(3):                      # 10 天前：两个窗口都在
    rows.append("203.0.113.%d,6,%s" % (130 + i, d10))
write(base, "k.csv", "\n".join(rows) + "\n")
run(base, "--import", os.path.join(base, "k.csv"), "--keep-days", "90")
first = len(load(base)["events"])
run(base, "--auto")
run(base, "--auto")
d = load(base)
ok(first == 8, "90 天窗口导入 8 个 IP", first)
ok(len(d["events"]) == 8, "空跑两次仍是 8 个，没被默认窗口砍掉", len(d["events"]))
ok(d.get("keep_days") == 90, "keep_days 记在文件里并被沿用", d.get("keep_days"))
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 15. 旧结构（schema 1，只有 events 没有 records）能平滑升级 ===")
tmp, base = fresh()
legacy = {
    "updated_at": 1, "source": "legacy", "keep_days": 90,
    "events": [
        {"ip": "203.0.113.140", "count": 5, "first": "2026-11-20 10:00:00",
         "last": "2026-11-20 10:00:00", "ports": ["80"], "vulns": ["旧数据"],
         "location": "", "type": "", "source": "cloud"},
        {"ip": "203.0.113.141", "count": 359, "first": "2026-10-13 00:00:00",
         "last": "2026-11-11 00:00:00", "ports": ["80"], "vulns": ["旧数据"],
         "location": "", "type": "", "source": "cloud"},
    ],
}
write(base, "cloud.json", json.dumps(legacy, ensure_ascii=False))
write(base, "l.csv",
      "来源IP,攻击次数,目标端口,攻击时间\n"
      "203.0.113.141,428,80,2026-11-11 00:00:00\n")
r = run(base, "--import", os.path.join(base, "l.csv"))
by = {e["ip"]: e for e in load(base)["events"]}
ok("升级" in (r.stdout + r.stderr), "日志说明结构升级", r.stdout + r.stderr)
ok(by.get("203.0.113.140", {}).get("count") == 5,
   "旧数据里没被新表覆盖的 IP 保留下来", by.get("203.0.113.140"))
ok(by.get("203.0.113.141", {}).get("count") == 428,
   "被新表覆盖的 IP 以新值为准（428，不是 359+428）", by.get("203.0.113.141"))
shutil.rmtree(tmp, ignore_errors=True)

print("\n" + ("全部通过" if fail == 0 else "有 %d 项失败" % fail))
sys.exit(0 if fail == 0 else 1)
