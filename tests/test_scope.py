#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scope.sh 测试：用假的 ipset / iptables 可执行脚本记录调用参数并模拟状态文件，
验证全端口封禁（all）与仅网站端口（web）两种模式的行为、幂等与状态自报。
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPE = os.path.join(HERE, "bin", "scope.sh")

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


def bash_path(p):
    # Windows PortableGit 需要 /c/... 形式的挂载路径
    p = os.path.abspath(p).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        p = "/" + p[0].lower() + p[2:]
    return p


def write_exe(path, body):
    with open(path, "w", newline="\n") as f:
        f.write(body)
    st = os.stat(path)
    os.chmod(path, st.st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


# 假 ipset：用文件模拟集合成员
IPSET_SH = r"""#!/usr/bin/env bash
MEM="$FAKE_DIR/ipset.list"
touch "$MEM"
cmd="${1:-}"
shift || true
case "$cmd" in
  list)
    # ipset list name -> 输出 Members: 之后每行一个成员
    echo "Name: xz-sentinel"
    echo "Members:"
    cat "$MEM"
    ;;
  create)
    # create name hash:net ...
    :
    ;;
  add)
    net="${2:-}"
    if ! grep -qxF "$net" "$MEM"; then echo "$net" >> "$MEM"; fi
    ;;
  del)
    net="${2:-}"
    grep -vxF "$net" "$MEM" > "$MEM.tmp" 2>/dev/null || true
    mv "$MEM.tmp" "$MEM"
    ;;
  flush)
    : > "$MEM"
    ;;
esac
exit 0
"""

# 假 iptables：记录全部参数行到规则列表
IPTABLES_SH = r"""#!/usr/bin/env bash
RULES="$FAKE_DIR/iptables.rules"
LOG="$FAKE_DIR/iptables.log"
touch "$RULES"
echo "$*" >> "$LOG"
if [ "${1:-}" = "-w" ]; then shift; fi
cmd="${1:-}"
shift || true
case "$cmd" in
  -S)
    echo "-P INPUT ACCEPT"
    cat "$RULES"
    ;;
  -C)
    want="$*"
    grep -qxF "$want" "$RULES" && exit 0 || exit 1
    ;;
  -D)
    want="$*"
    if [ -n "${2:-}" ] && [ -z "${3:-}" ] || [ "$1" != "-A" ] && [ "$1" != "-I" ]; then
        # iptables -D INPUT 1 (按行号删除)
        if echo "$1" | grep -qE '^[0-9]+$'; then
            awk -v n="$1" 'NR!=n' "$RULES" > "$RULES.tmp" && mv "$RULES.tmp" "$RULES"
            exit 0
        fi
    fi
    grep -vxF -- "-A $want" "$RULES" > "$RULES.tmp" 2>/dev/null || true
    mv "$RULES.tmp" "$RULES"
    exit 0
    ;;
  -I|-A)
    line="$*"
    # 提取要插入到文件里的规则串
    if [ "$1" = "-I" ] || [ "$1" = "INPUT" ]; then
        rule="-A $*"
    fi
    echo "$line" >> "$FAKE_DIR/last_insert"
    # 规范化保存（去掉链名与位置号）
    shift || true
    if [ "${0##*/}" ]; then :; fi
    ;;
esac
# 简化：对 -I/-A 用上面分支统一落盘
exit 0
"""


def main():
    tmp = tempfile.mkdtemp(prefix="xz-scope-test-")
    try:
        fake_dir = os.path.join(tmp, "fake")
        os.makedirs(fake_dir)
        base = os.path.join(tmp, "base")
        os.makedirs(os.path.join(base, "state"), exist_ok=True)

        # 写更贴近真实的假 ipset / iptables 脚本（python 辅助处理参数）
        ipset_py = os.path.join(fake_dir, "ipset.py")
        with open(ipset_py, "w") as f:
            f.write('''import sys, os
mem = os.path.join(os.environ["FAKE_DIR"], "ipset.list")
open(mem, "a").close()
args = sys.argv[1:]
if not args: sys.exit(0)
if args[0] == "list":
    print("Name: xz-sentinel\\nMembers:")
    for line in open(mem).read().splitlines():
        if line: print(line)
elif args[0] in ("add", "del"):
    net = args[2] if len(args) > 2 and args[1] == "xz-sentinel" else args[1]
    s = set(l for l in open(mem).read().splitlines() if l)
    if args[0] == "add": s.add(net)
    else: s.discard(net)
    open(mem, "w").write("\\n".join(sorted(s)) + ("\\n" if s else ""))
sys.exit(0)
''')
        ipt_py = os.path.join(fake_dir, "ipt.py")
        with open(ipt_py, "w") as f:
            f.write('''import sys, os
rf = os.path.join(os.environ["FAKE_DIR"], "iptables.rules")
lf = os.path.join(os.environ["FAKE_DIR"], "iptables.log")
open(rf, "a").close()
open(lf, "a").write(" ".join(sys.argv[1:]) + "\\n")
a = sys.argv[1:]
if a and a[0] == "-w": a = a[2:]
elif a and a[0].startswith("-w") and len(a[0]) > 2: a = a[1:]
rules = [l for l in open(rf).read().splitlines() if l]
def spec(tokens):
    # 去掉位置号并生成标准 -A 形式
    t = list(tokens)
    if len(t) >= 2 and t[0] in ("-I", "-A"):
        chain = t[1]
        rest = t[2:]
        if rest and rest[0].isdigit(): rest = rest[1:]
        return "-A " + chain + " " + " ".join(rest)
    return None
if not a: sys.exit(0)
if a[0] == "-S":
    print("-P INPUT ACCEPT")
    for r in rules: print(r)
    sys.exit(0)
if a[0] == "-C":
    # 判断子集匹配：input 规则与 rule 相等即可
    t = a[1:]
    if t and t[0] == "INPUT": t = t[1:]
    s = "-A INPUT " + " ".join(t)
    sys.exit(0 if s in rules else 1)
if a[0] in ("-I", "-A"):
    r = spec(a)
    if r:
        if a[0] == "-I": rules.insert(0, r)
        else: rules.append(r)
        open(rf, "w").write("\\n".join(rules) + "\\n")
    sys.exit(0)
if a[0] == "-D":
    if len(a) >= 2 and a[1] == "INPUT" and a[2].isdigit():
        idx = int(a[2]) - 1
        if 0 <= idx < len(rules):
            rules.pop(idx)
            open(rf, "w").write("\\n".join(rules) + ("\\n" if rules else ""))
        sys.exit(0)
    t = a[2:] if a[1] == "INPUT" else a[1:]
    s = "-A INPUT " + " ".join(t)
    if s in rules:
        rules.remove(s)
        open(rf, "w").write("\\n".join(rules) + ("\\n" if rules else ""))
        sys.exit(0)
    sys.exit(1)
sys.exit(0)
''')
        iptables = os.path.join(fake_dir, "iptables")
        ipset = os.path.join(fake_dir, "ipset")
        py_win = sys.executable.replace("\\", "/")
        write_exe(iptables, '#!/bin/sh\nexec "%s" "%s" "$@"\n' % (py_win, ipt_py.replace("\\", "/")))
        write_exe(ipset, '#!/bin/sh\nexec "%s" "%s" "$@"\n' % (py_win, ipset_py.replace("\\", "/")))

        with open(os.path.join(base, "deny.conf"), "w") as f:
            f.write("# test\ndeny 1.2.3.4;\ndeny 5.6.7.0/24;\ndeny 127.0.0.1;\n")

        env = dict(os.environ)
        env.update({
            "XZ_SENTINEL_BASE": base,
            "XZ_SENTINEL_LOG": os.path.join(base, "scope.log"),
            "XZ_IPTABLES_BIN": bash_path(iptables),
            "XZ_IPSET_BIN": bash_path(ipset),
            "FAKE_DIR": bash_path(fake_dir),
        })

        def run_scope(scope=None):
            if scope is not None:
                with open(os.path.join(base, "policy.json"), "w") as f:
                    json.dump({"scope": scope}, f)
            r = subprocess.run([shutil.which("bash") or "bash", SCOPE], env=env,
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
            if not os.path.exists(os.path.join(base, "state", "scope.json")):
                raise RuntimeError("scope.sh 未写 scope.json：rc=%s stdout=%s stderr=%s log=%s" % (
                    r.returncode, r.stdout, r.stderr,
                    open(os.path.join(base, "scope.log")).read() if os.path.exists(os.path.join(base, "scope.log")) else "none"))
            st = json.load(open(os.path.join(base, "state", "scope.json"), encoding="utf-8"))
            return r.returncode, st, open(os.path.join(fake_dir, "iptables.rules")).read().splitlines(), \
                set(l for l in open(os.path.join(fake_dir, "ipset.list")).read().splitlines() if l)

        rc, st, rules, members = run_scope("all")
        ok(rc == 0, "scope=all 退出码 0", rc)
        ok(st.get("ok") is True and st.get("iptables_rule") is True, "state/scope.json 报告 ok 与 iptables_rule", st)
        ok("1.2.3.4/32" in members and "5.6.7.0/24" in members, "合法公网段进了 ipset", sorted(members))
        ok("127.0.0.1/32" not in members, "回环地址未进 ipset", sorted(members))
        ok(any("match-set xz-sentinel src" in r and "-j DROP" in r for r in rules), "iptables INPUT 挂了 ipset DROP 规则", rules)

        # 再跑一次应幂等（规则仍只有 1 条）
        rc, st, rules2, members2 = run_scope(None)
        ok(len([r for r in rules2 if "xz-sentinel" in r and "DROP" in r]) == 1, "重复执行不产生重复 iptables 规则", rules2)

        # 切到 web 模式：摘除全端口规则但 ipset 数据保留，不影响 deny.conf
        rc, st, rules3, members3 = run_scope("web")
        ok(st.get("iptables_rule") is False and not any("xz-sentinel" in r and "DROP" in r for r in rules3),
           "scope=web 摘除全端口 DROP 规则", rules3)
        ok(members3 == members2, "scope=web 保留 ipset 数据（切回 all 即刻恢复）")
        ok(open(os.path.join(base, "deny.conf")).read().count("deny") == 3, "scope.sh 从不修改 deny.conf")

        # 切回 all 恢复
        rc, st, rules4, _ = run_scope("all")
        ok(st.get("iptables_rule") is True, "切回 all 恢复全端口 DROP", rules4)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("\n" + ("全部通过" if fail == 0 else "有 %d 项失败" % fail))
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
