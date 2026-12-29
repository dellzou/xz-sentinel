#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
install.sh 里 nginx 接入检测逻辑的测试。

那段逻辑在 install.sh 的 heredoc 里，这里把它独立抽出来跑同样的代码，
验证：
  - 已 include 时正确识别
  - 未 include 时能自动插入并 nginx -t 校验
  - 插入后 nginx -t 失败时回滚
  - 不自动改配置时只报 hint
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL = os.path.join(HERE, "bin", "install.sh")

fail = 0


def ok(c, label, got=""):
    global fail
    if c:
        print("  PASS  " + label)
    else:
        print("  FAIL  " + label + "  got=" + repr(got))
        fail += 1


def extract_block():
    """从 install.sh 里取出 python heredoc 正文。"""
    with open(INSTALL, encoding="utf-8") as f:
        src = f.read()
    m = re.search(r"python3 - \"\$BASE\" \"\$SRC\" \"\$NGINX\" \"\$AUTO_INCLUDE\" \"\$STATE\" \"\$SITE_CONF\" <<'PY'\n(.*?)\nPY\n",
                  src, re.S)
    return m.group(1) if m else None


block = extract_block()
ok(block is not None, "能从 install.sh 抽出 nginx 检测逻辑")
if block is None:
    sys.exit(1)

# 这段逻辑里路径是硬编码的候选目录。测试时替换成临时目录。
# nginx_conf 给了就同时把 nginx_conf_path() 的候选表换掉，
# 这样才能测到 http 级接入（那段要先读到 nginx.conf 才找得到 include 目录）。
def build_script(conf_dir, nginx_conf=None):
    s = block.replace(
        'conf_dirs = ["/www/server/panel/vhost/nginx", "/etc/nginx/conf.d", "/etc/nginx/sites-enabled",\n'
        '             "/etc/nginx", "/usr/local/nginx/conf", "/usr/local/nginx/conf.d"]',
        'conf_dirs = [__CONF_DIR__]'
    ).replace("__CONF_DIR__", repr(conf_dir))
    # 整体替换 nginx_conf_path()，杜绝测试读取或写入宿主机真实 nginx.conf / 宝塔 vhost 目录
    i1 = s.index("def nginx_conf_path():")
    i2 = s.index('site_conf = ""', i1)
    s = s[:i1] + 'def nginx_conf_path():\n    return ' + repr(nginx_conf or "") + '\n\n' + s[i2:]
    return s


def make_env(nginx_ok=True):
    tmp = tempfile.mkdtemp(prefix="xzs-ngx-")
    conf = os.path.join(tmp, "nginx")
    os.makedirs(conf, exist_ok=True)
    base = os.path.join(tmp, "sentinel")
    state = os.path.join(base, "state")
    os.makedirs(state, exist_ok=True)
    with open(os.path.join(base, "deny.conf"), "w") as f:
        f.write("deny 1.2.3.4/32;\n")
    # 假站点配置
    wp_root = os.path.join(tmp, "www", "wwwroot", "wordpress")
    os.makedirs(wp_root, exist_ok=True)
    site = os.path.join(conf, "xiaozou123.cn.conf")
    with open(site, "w") as f:
        f.write("server {\n    listen 80;\n    server_name xiaozou123.cn;\n"
                "    root " + wp_root + ";\n}\n")
    # 假 nginx。Windows 不能直接执行带 shebang 的脚本，用 .cmd；
    # Linux 上仍用 shell 脚本。
    nginx = os.path.join(tmp, "nginx.bin")
    if os.name == "nt":
        nginx = os.path.join(tmp, "nginx.cmd")
        with open(nginx, "w", newline="\r\n") as f:
            f.write("@echo off\r\n")
            f.write("if \"%%1\"==\"-t\" exit /b %d\r\n" % (0 if nginx_ok else 1))
            f.write("exit /b 0\r\n")
    else:
        with open(nginx, "w") as f:
            f.write("#!/bin/sh\nif [ \"$1\" = \"-t\" ]; then exit %d; fi\nexit 0\n"
                    % (0 if nginx_ok else 1))
        os.chmod(nginx, 0o755)
    return tmp, base, state, conf, site, nginx


def run_case(name, auto, nginx_ok=True, preincluded=False, with_nginx_conf=False):
    tmp, base, state, conf, site, nginx = make_env(nginx_ok)
    if preincluded:
        with open(site, "w") as f:
            f.write("server {\n    include %s;\n    listen 80;\n}\n"
                    % os.path.join(base, "deny.conf"))
    nginx_conf = None
    if with_nginx_conf:
        # 复刻宝塔的写法：http 与 { 分两行，http 块内 include vhost 目录
        nginx_conf = os.path.join(tmp, "nginx.conf")
        with open(nginx_conf, "w", encoding="utf-8") as f:
            f.write("events {\n    worker_connections 512;\n}\n"
                    "http\n    {\n"
                    "        include       mime.types;\n"
                    "        include       proxy.conf;\n"
                    "        include       %s/*.conf;\n"
                    "}\n" % conf)
    script = build_script(conf, nginx_conf)
    path = os.path.join(tmp, "check.py")
    with open(path, "w", encoding="utf-8") as f:
        f.write(script)
    r = subprocess.run(
        [sys.executable, path, base, os.path.join(tmp, "www", "wwwroot", "wordpress", "wp-content", "plugins", "xz-sentinel"),
         nginx, "1" if auto else "0", state, ""],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    import json
    jp = os.path.join(state, "nginx.json")
    data = json.load(open(jp, encoding="utf-8")) if os.path.exists(jp) else {}
    return tmp, site, base, data, r


print("=== 1. 已 include：正确识别，不动配置 ===")
tmp, site, base, data, r = run_case("pre", auto=True, preincluded=True)
before = open(site, encoding="utf-8", errors="replace").read()
ok(data.get("include_found") is True, "识别为已接入", data)
ok(data.get("site_conf") == site, "记录站点配置路径", data.get("site_conf"))
ok(open(site, encoding="utf-8", errors="replace").read() == before, "未修改已有配置")
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 2. 未 include + 允许自动改：插入并校验 ===")
tmp, site, base, data, r = run_case("auto", auto=True)
after = open(site, encoding="utf-8", errors="replace").read()
ok(data.get("include_found") is True, "改完识别为已接入", data)
ok(("include %s;" % os.path.join(base, "deny.conf")) in after,
   "配置里出现 include 行", after)
ok(after.count("server {") == 1, "没有重复插入 server 块")
ok(len([x for x in os.listdir(os.path.dirname(site)) if ".xz-bak-" in x]) == 0,
   "成功后清理了备份文件", os.listdir(os.path.dirname(site)))
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 3. 未 include + 自动改 + nginx -t 失败：必须回滚 ===")
tmp, site, base, data, r = run_case("rollback", auto=True, nginx_ok=False)
after = open(site, encoding="utf-8", errors="replace").read()
ok(data.get("include_found") is False, "回滚后仍是未接入", data)
ok("sentinel" not in after, "插入的 include 已撤回", after)
ok("server {" in after, "原始配置结构保留", after)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 4. 未 include + 不自动改：只给 hint ===")
tmp, site, base, data, r = run_case("noauto", auto=False)
after = open(site, encoding="utf-8", errors="replace").read()
ok(data.get("include_found") is False, "报告未接入", data)
ok("include" in (data.get("hint") or ""), "给出手工修复提示", data.get("hint"))
ok("sentinel" not in after, "没有改动配置", after)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 5. 幂等：重复跑不会插第二次 ===")
tmp, base, state, conf, site, nginx = make_env()
script = build_script(conf)
path = os.path.join(tmp, "check.py")
open(path, "w", encoding="utf-8").write(script)
args = [sys.executable, path, base, os.path.join(tmp, "www", "wwwroot", "wordpress", "wp-content", "plugins", "xz-sentinel"),
        nginx, "1", state, ""]
subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
txt = open(site, encoding="utf-8", errors="replace").read()
inc = txt.count("include " + os.path.join(base, "deny.conf"))
ok(inc == 1, "只插入一次（幂等）", inc)
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 6. http 级接入：宝塔那种 http 与 { 分两行的写法也要认 ===")
tmp, site, base, data, r = run_case("http", auto=True, with_nginx_conf=True)
confdir = os.path.dirname(site)
httpf = os.path.join(confdir, "05-xz-sentinel-deny.conf")
ok(data.get("http_level") is True, "报告为 http 级接入（全端口生效）", data)
ok(os.path.isfile(httpf), "在 http include 目录下生成了接入文件", os.listdir(confdir))
if os.path.isfile(httpf):
    body = open(httpf, encoding="utf-8", errors="replace").read()
    ok(("include %s;" % os.path.join(base, "deny.conf")) in body,
       "接入文件指向当前 deny.conf", body)
ok(data.get("http_conf") == httpf, "nginx.json 记录了 http 接入文件路径",
   data.get("http_conf"))
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 7. http 级 nginx -t 失败：撤掉接入文件，不留半截配置 ===")
tmp, site, base, data, r = run_case("httpfail", auto=True, nginx_ok=False,
                                    with_nginx_conf=True)
confdir = os.path.dirname(site)
httpf = os.path.join(confdir, "05-xz-sentinel-deny.conf")
ok(data.get("http_level") is False, "回滚后不报告 http 级接入", data)
ok(not os.path.isfile(httpf), "失败时接入文件已被删除（否则 nginx 一直起不来）",
   os.listdir(confdir))
shutil.rmtree(tmp, ignore_errors=True)

print("\n=== 8. 已经 http 级接入过：再跑一次不重写、不误报 ===")
tmp, base, state, conf, site, nginx = make_env()
nginx_conf = os.path.join(tmp, "nginx.conf")
with open(nginx_conf, "w", encoding="utf-8") as f:
    f.write("events {\n    worker_connections 512;\n}\n"
            "http\n    {\n        include       %s/*.conf;\n}\n" % conf)
script = build_script(conf, nginx_conf)
path = os.path.join(tmp, "check.py")
open(path, "w", encoding="utf-8").write(script)
args = [sys.executable, path, base,
        os.path.join(tmp, "www", "wwwroot", "wordpress", "wp-content", "plugins", "xz-sentinel"),
        nginx, "1", state, ""]
subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
httpf = os.path.join(conf, "05-xz-sentinel-deny.conf")
first = open(httpf, encoding="utf-8", errors="replace").read()
mtime1 = os.path.getmtime(httpf)
import time as _t
_t.sleep(0.05)
r2 = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
second = open(httpf, encoding="utf-8", errors="replace").read()
ok(first == second, "内容没变", second)
ok(os.path.getmtime(httpf) == mtime1, "文件未被重写", os.path.getmtime(httpf))
ok("已在 http 级接入" in r2.stdout, "第二次直接识别为已接入", r2.stdout)
ok(not [x for x in os.listdir(conf) if ".xz-bak-" in x], "没留下备份垃圾",
   os.listdir(conf))
shutil.rmtree(tmp, ignore_errors=True)

print("\n" + ("全部通过" if fail == 0 else "有 %d 项失败" % fail))
sys.exit(0 if fail == 0 else 1)
