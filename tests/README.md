# XZ Sentinel 测试

这些脚本在本地（Windows + Git Bash / Linux）验证核心逻辑，不需要 WordPress、
不需要 nginx、不需要真实 access log。测试夹具都是临时目录，跑完自动清理。

## 一键跑全部

```bash
# Linux / macOS / WSL / Git Bash
bash tests/run_all.sh
```

```powershell
# Windows PowerShell（没有 bash 时用这个，会跳过 shell 相关用例）
powershell -ExecutionPolicy Bypass -File tests/run_all.ps1
```

## 各个测试在验什么

| 文件 | 验证内容 |
|---|---|
| `test_data.php` | CIDR 规范化、校验口径（与 export.sh 的 /8、/32 下限一致）、覆盖判定 |
| `test_health.php` + `run_health.ps1` | 组件健康红绿灯、封禁一致性、生效标记、XSS 转义 |
| `test_stats.py` | 日志解析、分类、状态码统计、404 洪水识别、自动封禁、增量与轮转 |
| `test_export.py` | 名单合并、非法内容丢弃、**空结果不覆盖**、nginx -t 失败回滚、幂等 |
| `test_install_nginx.py` | nginx include 检测、自动接入、失败回滚、重复执行幂等 |
| `test_render.php` + `run_render.ps1` | 真跑一遍页面渲染：结构是否完整、payload 能否解析、XSS 是否被转义 |
| `test_menu.php` | 菜单注册参数：挂在仪表盘下、显示名、slug 不变、跳转链接不 404 |
| `test_banstatus.php` + `run_banstatus.ps1` | 封禁状态的六种情形：nginx / fail2ban / 两层 / 待下发 / 未封 / IPv6 |
| `test_selflock.php` + `run_selflock.ps1` | 自锁保护：客户端 IP 解析、白名单、双向重叠判定 |
| `check_js.py` | JS 括号与字符串平衡自检（没有 node 时的兜底） |

## 为什么这些测试值得存在

三个曾经能让整条防护链路"看起来在跑、实际没跑"的缺陷，每个都有回归用例：

1. **`export.sh` 拿空文件覆盖 `deny.conf`** —— python 出错时把全部封禁清零，
   还在日志里写 `OK reloaded, 0 entries`。见 `test_export.py` 用例 4。
2. **`deny.conf` 没被 nginx include** —— 看板显示"已生效"，但 403 不会发生。
   见 `test_install_nginx.py` 与 `test_health.php` 的 `noinclude`。
3. **IPv6 与 CIDR 的生效判定恒为假** —— 管理员看到永远红色的条目，会去重复排查。
   见 `test_data.php` 与 `test_health.php` 的 `activeflags`。

## 环境要求

- PHP 7.4+（只跑 `php -l` 与纯函数，不需要扩展）
- Python 3.8+
- bash（`export.sh` 与 `install.sh` 的用例）
