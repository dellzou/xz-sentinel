#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""粗略的 JS 语法自检：括号平衡 + 常见错误。

没有 node 时的兜底。会跳过字符串、模板串、注释、正则字面量。
不能替代真正的 parser，但能抓住漏括号、多余的 `)`、字符串未闭合这类
改代码时最容易犯的错。
"""
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "assets/admin.js"
src = open(path, encoding="utf-8").read()

stack = []
pairs = {")": "(", "]": "[", "}": "{"}
# 支持的行号计数
line = 1
i = 0
n = len(src)
issues = []

# 上一次有意义的 token，用来判断 "/" 是除号还是正则开始
prev_sig = ""

while i < n:
    c = src[i]

    if c == "\n":
        line += 1
        i += 1
        continue

    # 注释
    if c == "/" and i + 1 < n and src[i + 1] == "/":
        while i < n and src[i] != "\n":
            i += 1
        continue
    if c == "/" and i + 1 < n and src[i + 1] == "*":
        i += 2
        while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
            if src[i] == "\n":
                line += 1
            i += 1
        i += 2
        continue

    # 字符串
    if c in "'\"":
        quote = c
        start_line = line
        i += 1
        while i < n:
            if src[i] == "\\":
                i += 2
                continue
            if src[i] == quote:
                break
            if src[i] == "\n":
                line += 1
            i += 1
        if i >= n:
            issues.append("第 %d 行：字符串未闭合" % start_line)
        i += 1
        prev_sig = "str"
        continue

    # 模板字符串（简化：不处理 ${} 里的嵌套）
    if c == "`":
        start_line = line
        i += 1
        depth = 0
        while i < n:
            if src[i] == "\\":
                i += 2
                continue
            if src[i] == "\n":
                line += 1
            if src[i] == "$" and i + 1 < n and src[i + 1] == "{":
                depth += 1
                i += 2
                continue
            if src[i] == "}" and depth > 0:
                depth -= 1
                i += 1
                continue
            if src[i] == "`" and depth == 0:
                break
            i += 1
        if i >= n:
            issues.append("第 %d 行：模板串未闭合" % start_line)
        i += 1
        prev_sig = "str"
        continue

    # 正则字面量：前一个有意义字符是这些符号或关键字开头时，"/" 是正则
    if c == "/":
        if prev_sig in ("", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "return"):
            start_line = line
            i += 1
            in_class = False
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == "[":
                    in_class = True
                elif src[i] == "]":
                    in_class = False
                elif src[i] == "/" and not in_class:
                    break
                elif src[i] == "\n":
                    issues.append("第 %d 行：正则未闭合" % start_line)
                    break
                i += 1
            i += 1
            prev_sig = "re"
            continue

    if c in "([{":
        stack.append((c, line))
        prev_sig = c
        i += 1
        continue

    if c in ")]}":
        if not stack:
            issues.append("第 %d 行：多余的 %s" % (line, c))
        else:
            opener, oline = stack.pop()
            if opener != pairs[c]:
                issues.append("第 %d 行：%s 与第 %d 行的 %s 不匹配"
                              % (line, c, oline, opener))
        prev_sig = c
        i += 1
        continue

    if not c.isspace():
        # 抓 "return" 之类关键字
        m = re.match(r"[A-Za-z_$][\w$]*", src[i:])
        if m:
            word = m.group(0)
            prev_sig = word
            i += len(word)
            continue
        prev_sig = c

    i += 1

for opener, oline in stack:
    issues.append("第 %d 行的 %s 未闭合" % (oline, opener))

if issues:
    print("发现问题：")
    for x in issues:
        print("  -", x)
    sys.exit(1)

print("括号与字符串平衡，未发现明显语法问题")
