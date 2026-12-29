# 站点防护

WordPress 后台的入侵防护闭环看板：看今日谁在打、打了什么、封了没有。

为 [xiaozou123.cn](https://xiaozou123.cn) 而写，跑在宝塔 + Nginx + fail2ban 的个人站上。

## 它解决什么问题

真正的检测在这台机器之外：**腾讯云主机安全**能发现网络攻击（Laravel 信息泄露、
PHP CGI RCE、Vite 任意文件读取……），能看到源 IP、打了哪个端口、命中哪个漏洞，
但它**不负责封禁**。所以它的告警会一直挂在「待处理」——安全状况无法落地。

这个插件补的就是最后这一公里：

- **腾讯云报了什么**，全部落到本机（导出 xlsx 拖进来，或配密钥直接调 API）
- **报的那些 IP 到底封住了没有**，不是"面板上写着已封禁"，是反查 `deny.conf` 确认
- **8080/8090/8444 这些独立端口也一起挡**，不只是 WordPress 的 80/443
- 顺带保留自己的日志侧检测：路径探测 / 注入 / 登录爆破 / 用户枚举 / 404 扫描，
  以及正常的爬虫豁免

它的定位是**闭环**：检测在云上，落地在本机，面板负责证明这两端接上了。
所以它不重复造轮子——蜜罐、WAF、态势感知、漏洞扫描交给腾讯云主机安全更专业。

黑名单可以在后台直接加减，不用 SSH。封完不用去服务器验证：看板会反查
`deny.conf`，告诉你这条到底下发了没有。

## 架构

WordPress 跑在 PHP-FPM 里，而 PHP 被禁了 `exec/shell_exec/proc_open`——插件**调不了** `fail2ban-client`，也 `reload` 不了 nginx。所以数据和控制是分开的：

```
腾讯云主机安全 ──→ cloud.py ──→ cloud.json ───────────────┐
Nginx ──写──→ access.log ──读──→ stats.py ──→ stats.json ─┤
                                                          ├─→ 插件（只读文件）
fail2ban ──→ status.py ──→ status.json ───────────────────┤
        ↑                                                 │
        │                                                 │
   export.sh ←── admin.json ←── 插件（后台录入，www 可写）──┘
        │
        └──→ deny.conf ──→ nginx include → 403
              │
              └──→ state/export.json ──→ 插件（下发是否成功、几条、何时）
```

- **检测**：`stats.py` 增量解析 access log，按天分桶，5 分钟一次
- **承接**：`cloud.py` 把腾讯云告警汇成 `cloud.json`（导入 / API），30 分钟一次
- **控制**：`export.sh` 合并四份名单（手工 / 后台 / 自动 / 腾讯云），`nginx -t` 通过才下发，60 秒一次
- **自检**：`export.sh` 每次把结果写进 `state/export.json`，`install.sh` 把 nginx 接入状态写进 `state/nginx.json`
- **呈现**：插件只读 JSON，所有写操作只有一处——`admin.json`

闭环的关键是最后一段：**面板不仅读数据，还读"动作有没有成功"**。
没有这两个 state 文件，看板只能猜；有了它，才能报出"上次下发失败了"和"封禁压根没接进 nginx"。

### 为什么要把 include 提到 http 级

原本 `deny.conf` 只被 `wordpress.local.conf` 的 server 块 include，于是只有
80/443 上的 WordPress 受保护。但这台机器上还有：

| 端口 | 是什么 | 有没有被 deny 覆盖 |
|------|--------|--------------------|
| 80 / 443 | WordPress | 有 |
| 8090 | 测速页（`xz-speedtest.conf`） | **原本没有** |
| 8443 / 8444 | 公网 IP 检测端点（`xz-ipcheck.conf`） | **原本没有** |
| 39010 | CGNAT 工具（`cgnat-tool.conf`） | **原本没有** |
| 888 | phpMyAdmin（nginx.conf 内，已 `allow 127.0.0.1`） | 不需要 |

腾讯云报的告警里有 14 条打 8090、1 条打 8444——**即使把 IP 写进 `deny.conf`
也拦不住**，因为那几个 server 块根本不 include 这份名单。

宝塔的 `nginx.conf` 第 118 行在 `http` 块内有
`include /www/server/panel/vhost/nginx/*.conf;`，所以 `install.sh` 会往那个目录
放一个只含一行的 `05-xz-sentinel-deny.conf`，把 deny 提到 http 级——所有 server
块自动继承，不用改宝塔自己的配置。

> 一个例外：用 `return` 写的 location（如 `/healthz`、`/8444/ip`）在 rewrite
> 阶段就返回了，`deny` 拦不到。这两个端点只回静态字符串、不读磁盘，风险可接受。

## 安装

本机执行（`deploy.sh` 是**本地推服务器**的脚本，不要在服务器上跑它）：


```bash
git clone https://github.com/dellzou/xz-sentinel.git
cd xz-sentinel
./deploy.sh
```

`deploy.sh` 会同步插件到 `wp-content/plugins/xz-sentinel/`，然后跑 `bin/install.sh`：

1. 建数据目录、装三个脚本（并把 nginx 绝对路径写进 `export.sh`）
2. **检测站点配置有没有 include `deny.conf`，没有就自动补上（带备份与 `nginx -t` 校验，失败回滚）**
3. 建两个 systemd timer
4. 立即跑一次采集与导出

首次采集要全量读一遍 access log（370MB 约 30–60 秒），之后靠游标增量。

激活插件：

```bash
wp plugin activate xz-sentinel --path=/usr/local/lighthouse/softwares/wordpress
```

后台入口：**仪表盘** → **站点防护**（或仪表盘首页的「站点防护 · 今日」小工具）。

安装完建议看一眼 `cat /www/server/sentinel/state/nginx.json`，
确认 `include_found` 是 `true`。是 `false` 说明自动接入没成功（多半是站点配置
结构特殊），照 `hint` 里的提示手工加一行 `include` 即可。

### 宝塔用户：open_basedir

宝塔的「防跨站攻击」会在站点根生成 `.user.ini`：

```ini
open_basedir=/path/to/wordpress/:/tmp/:/www/server/sentinel/
```

数据目录在站点外，**PHP-FPM 读不到**。表现是看板报"stats.json 不存在"，但文件明明在那里；`wp eval` 测试一切正常，浏览器打开就报错——因为 CLI 的 php.ini 没有这条限制，FPM 才有。

```bash
cd /path/to/wordpress
chattr -i .user.ini
cp -a .user.ini .user.ini.bak_$(date +%Y%m%d)
# 在 open_basedir 末尾追加 :/www/server/sentinel/
vi .user.ini
chattr +i .user.ini
systemctl reload php-fpm-83
```

`.user.ini` 有 `user_ini.cache_ttl`（默认 300 秒）缓存，reload PHP-FPM 可以立即生效。

插件会自己检测这种情况并给出准确提示（`xzs_diag()` 判断 open_basedir 是否覆盖数据目录），不会误导你去重装定时任务。

## 目录

```
/usr/local/lighthouse/.../plugins/xz-sentinel/   插件本体
/www/server/sentinel/                            数据与执行脚本（web 根之外）
├── stats.json      攻击统计（5 分钟刷新）
├── status.json     fail2ban 状态（5 分钟刷新）
├── deny.conf       nginx 实际生效的封禁（60 秒刷新）
├── deny.prev       上一版 deny.conf（nginx -t 失败时回滚用）
├── admin.json      后台录入的黑名单（www 可写）
├── manual.txt      SSH 手工维护（root 写）
├── pending.json    已废弃（v0.6.0 前是本机自动封禁，现在恒为空，仅为兼容保留）
├── cloud.json      腾讯云告警汇总（cloud.py 写，export.sh 读）
├── web-cloud.json  网页后台导入的腾讯云导出（www 就地写，导入即封）
├── unban-ignore.json 后台解封腾讯云 IP 的豁免名单（www 写，export.sh 跳过）
├── policy.json     封禁范围策略（all 全端口 / web 仅网站端口，默认 all）
├── cloud-cred.json 腾讯云 API 密钥（可选，600，root 写）
├── cloud-inbox/    告警 xlsx 收件箱（导出的表丢进来，自动导入后挪 processed/）
├── export.sh       合并 → deny.conf → reload → 调 scope.sh 同步防火墙层
├── scope.sh        全端口封禁层：同步 ipset xz-sentinel 与 iptables INPUT DROP
├── stats.py        日志 → stats.json
├── status.py       fail2ban → status.json
├── cloud.py        腾讯云 → cloud.json（也会合并 web-cloud.json 的 records）
└── state/
    ├── cursor.json  日志读取游标（inode + offset）
    ├── daily.json   按天分桶的原始统计（保留 30 天）
    ├── export.json  上次下发的成败与条数（export.sh 写）
    ├── scope.json   全端口封禁层状态（scope.sh 写）
    └── nginx.json   deny.conf 是否已接入 nginx（install.sh 写）
```

## v0.7.0：网页导入、秒级下发、全端口封禁与解封豁免

- **后台直接导入**：仪表盘 → 站点防护 → 腾讯云面板上传导出文件（`.xlsx` / `.csv` / `.txt`，≤20MB）或粘贴腾讯云临时下载链接。PHP 直接解析（不依赖外部 shell），过滤回环/内网保留地址与 `self.txt` 后写入 `web-cloud.json`，按事件指纹 `sha1(ip|port|vuln|time)` 去重，重复导入同一文件不会翻倍。
- **秒级下发（systemd path 监听）**：`xz-sentinel-kick.path` 监听 `web-cloud.json`、`admin.json`、`policy.json`、`unban-ignore.json`，文件一变更就拉起 `xz-sentinel-export.service`（实测从网页导入到 `deny.conf` 和 ipset 生效约 **1 秒**）。60 秒 `export.timer` 保留作兜底。www 无需 sudo、无需改 php.ini 的 `disable_functions`。
- **全端口封禁（`policy.json` `scope=all`，默认）**：`export.sh` 每次下发后调用 `scope.sh`，把 `deny.conf` 里的网段增量同步进 ipset 集合 `xz-sentinel`（不做 flush，避免瞬间放空），并在 iptables `INPUT` 链首维护 `-m set --match-set xz-sentinel src ! -i lo -j DROP`。nginx 管 HTTP 403，iptables/ipset 把名单内 IP 的所有入站 TCP/UDP 端口一并拦掉。切到 `web` 只摘除 iptables 全端口 DROP 规则，保留 ipset 数据与 nginx 封禁。`scope.sh` 额外过滤回环网段、带 `-w 5` 等 xtables 锁，不影响 fail2ban。
- **腾讯云 IP 的解封与豁免**：黑名单列表按来源筛选（手动 / 腾讯云 / 自动或全部）。腾讯云来源 IP 不在 `admin.json` 里，点「解除」时 `xzs_remove_ban` 把它写入 `unban-ignore.json`；`export.sh` 合并时对所有非 `manual.txt` 来源跳过豁免网段，kick 在 1–2 秒内把它从 `deny.conf` 和 ipset 同时撤掉。后台手动再次封禁同一 IP 会自动取消豁免；`manual.txt`（root SSH 手工名单）来源的 IP 拒绝在网页解除。

## v0.7.1：黑名单与腾讯云告警表格分页

- 「黑名单」和「腾讯云检测到的攻击」两个表格默认每页 20 条，表格下方有「上一页 / 页码（≤10 页全显示，更多折叠省略号）/ 下一页 / 每页 20·50·100 条切换」，纯前端切页不刷新页面。
- 黑名单的来源筛选与 IP 搜索直接作用于分页器：筛选时自动回到第 1 页，分页总数按筛选结果重算。版本号升级使 `admin.js` / `admin.css` 的 `?ver=` 缓存戳自动更新。

## 腾讯云告警怎么进来

有三路：网页直接上传最快（秒级生效），其次是 SSH 丢收件箱和 API 定时拉取。

### 一、后台网页上传（推荐，秒级生效）

WordPress 后台 → 仪表盘 → 站点防护 → 腾讯云面板 →「导入腾讯云导出文件」，选文件或粘贴 COS 临时链接即可，不用登录服务器。下方「封禁范围」可选全端口或仅网站端口。

### 二、SSH 丢收件箱（不需要密钥）

控制台「主机安全 → 网络攻击」页右上角有导出，得到的 xlsx 也可以直接丢进收件箱：

```bash
scp 网络攻击导出.xlsx xz:/www/server/sentinel/cloud-inbox/
```

`cloud-inbox` 权限 700，30 分钟内 `cloud.py --auto` 会导入、改名挪进
`processed/`，再 60 秒内 `export.sh` 写进 `deny.conf`。支持 `.xlsx` `.csv` `.txt`，
列顺序随意（按表头认），中文表头（来源IP / 目标端口 / 漏洞名称 / 攻击时间 /
攻击次数 / 处理状态）和英文表头都认。

**可以放心反复导。** 腾讯云导出的表是「当前筛选条件的完整快照」，不是增量——
10 月导一张、11 月再导一张，11 月那张里本来就包含 10 月的全部告警。`cloud.py`
按事件指纹（来源 IP + 目标端口 + 漏洞 + 攻击时间）去重，同一事件重复出现时
以新表的次数为准、不累加，所以同一张表导十次结果也和导一次一样。

> 这条是 2026-11-30 修的。旧版只按 IP 累加次数、不记事件身份，
> 拿真实现场验过：先导 10 月那张（106 IP / 1441 次）、再导 11 月那张，
> 次数会变成 3777（真值 2336），`176.65.144.71` 从 359 次变 787 次；
> 同一张表导两次同样翻倍。现在 `cloud.json` 里多了 `records` 数组存
> 每条告警的身份指纹，`events` 只是它的聚合投影。

手工导入也可以，能顺便指定保留天数：

```bash
python3 /www/server/sentinel/cloud.py --import /tmp/攻击.xlsx --keep-days 90
```

保留期默认 **90 天**（运营商的 IP 会被回收，永久保留迟早会封到今天正常用户；
而腾讯云控制台能翻到的最早告警大致就在 90 天这个量级）。

`--keep-days` 是「数据集属性」，不是单次命令参数：写进 `cloud.json` 后，
后续不带参数的运行（包括每 30 分钟的 `cloud.py --auto` 定时器）都沿用文件里
记着的值，不会退回默认。想改窗口就用 `--keep-days` 再跑一次，或用环境变量
`XZ_CLOUD_KEEP_DAYS`。

> 这条也是同一天修的。旧版把 `--keep-days` 当单次参数，定时器空跑时按默认
> 窗口重新裁一刀：用 90 天导进去的 178 个 IP，下一轮 `--auto` 就剩 91 个，
> 已经下发到 `deny.conf` 的封禁会莫名其妙消失。

### 二、配密钥直连 API（能自动跟进）

需要一个有主机安全读权限的腾讯云子账号密钥，写进
`/www/server/sentinel/cloud-cred.json`（自己 `chmod 600`，root 持有）：

```json
{"secret_id": "AKID...", "secret_key": "..."}
```

之后 `cloud.py --pull` 会调 `DescribeAttackEvents` 拉「待处理」告警。
也可以用环境变量 `TENCENTCLOUD_SECRET_ID` / `TENCENTCLOUD_SECRET_KEY`。

> 注意：腾讯云 API 只能把**新告警**的默认状态改掉
> （`ModifyNetAttackSetting`），已经存在的 192 条不会因为你本地封了就消失，
> 它那边会一直是「待处理」。这是设计使然——**腾讯云只负责发现，封禁是我们做的**，
> 所以看板里"腾讯云告警"和"封禁一致性"必须是两行，不能合成一行看。

## 攻击分类

互斥，优先级从高到低。`stats.py` 与 `fail2ban/filter.d/xz-scanner.conf` 的路径列表要同步改。

| 类型 | 判据 | 例 |
|---|---|---|
| 路径探测 | 凭据/配置类路径 | `/.env`、`/.git/`、`mcp_config.json`、`wp-config.bak` |
| 注入尝试 | SQLi / 穿越 / RCE / XSS | `union select`、`../../`、`/etc/passwd`、`${jndi` |
| 登录爆破 | POST 到登录入口 | `POST /wp-login.php`、`POST /xmlrpc.php` |
| 用户枚举 | 用户列表接口 | `/wp-json/wp/v2/users`、`?author=1` |

静态资源（css/js/图片）不参与判定，能省一半以上的解析时间。

### 404 洪水与限流也看得到

只看固定路径列表会漏掉占比最大的一类扫描：`/?p=123`、`/random-string` 这种
不存在的 URL。所以 `stats.py` 现在还做两件事：

- 统计每天的响应状态码分布；**404/403 达到 50 次的 IP** 进"疑似扫描"清单，
  并算出 404 占比判它是扫描器还是爬虫。**这张表只提示，不会自动封任何人。**
- 单独统计 **429/503**（`limit_req` 拦下来的）。这个数在涨，说明限流在工作；
  一直是 0 而攻击数在涨，说明该给站点加 `limit_req` 了。

管理员自己的登录不会算成爆破：在 `status.py`/`stats.py` 的运行环境里设
`XZ_SELF_IPS=你的IP`，或让自己的登录 UA 带 `XZSELF` 即可排除。

## 黑名单的三个来源

| 来源 | 谁写 | 后台能改吗 |
|---|---|---|
| 后台录入 | 插件 → `admin.json` | 能，增删都在这里 |
| SSH 手工 | 你 → `manual.txt` | 不能，显示"需在服务器修改" |
| 腾讯云告警 | `cloud.py` → `cloud.json` | 不能，随告警表自动更新 |

三者合并去重后写入 `deny.conf`。任何一条都要过 `ipaddress` 校验——`admin.json` 由 www 用户可写，等价于提权入口，所以非法内容直接丢弃，不做"尽力修复"。
`cloud.json` 虽然由 root 写，但同样过一遍校验：它是从外部导入的文件，不该被信任。

> **v0.6.0 变更**：原先还有第四个来源 `pending.json`（本机 404 洪水自动封禁），
> 已撤掉。检测分工给了腾讯云主机安全，本机再自己判一遍只会产生两套不一致的
> 结论——而本机判据的误判代价（封掉 127.0.0.1、封掉爬虫）远高于收益。
> 升级时 `install.sh` 会把旧的 `pending.json` 内容迁移进 `manual.txt` 再清空，
> 保证已经在生效的封禁不会因为这次改动被悄悄释放。

IPv4 前缀小于 `/8`、IPv6 小于 `/32` 的条目会被丢弃（防止手滑封掉整段公网）。
后台录入时用同一口径校验，不会出现"提示已加入、实际被丢掉"。

保留地址（127.0.0.0/8、10.0.0.0/8、::1 等）和 `self.txt` 里的自身 IP 一律不自动封。
三个来源里只有 `manual.txt` 例外——那是 root 亲手写的，允许封内网。

### 自锁保护

后台封禁没有白名单曾经出过一次真实事故：管理员在外面用手机登录，恰好与
扫描流量落在同一个出口 IP，被判成 scanner 后自己也被封，后台进不去。

现在 `xzs_self_lock_reason()` 会在写入前判一次：目标 IP 命中你自己登记的
白名单、或与它双向重叠（封 `/24` 而你在里面），就回 `need_confirm`，
前端弹一次确认。**确认后照常执行**——管理员确实要封自己也是合法操作。

自己的 IP 登记在数据目录的 `self.txt`（一行一个，支持 CIDR，SSH 可改）：

```bash
cat > /www/server/sentinel/self.txt <<'EOF'
198.51.100.20
203.0.113.0/24
2001:db8::1
EOF
```

也可以在 `wp-config.php` 里写 `define('XZ_SELF_IPS', '1.2.3.4,5.6.7.0/24');`。
两个来源会合并，都不需要 www 可写，避免被提权路径改写。

插件还会自动把**当前访问者的 IP**纳入判定——即使 `self.txt` 是空的，
封自己当前所在的 IP 仍会提示。

## 附带的安全建议

插件只管封禁，不替代服务器配置。以下几条独立于插件，但在部署时值得顺手做：

```nginx
# 站点已安装，install.php 只会输出"已经安装"，但每次请求都要加载 wp-load.php
# 并查库，扫描器批刷时白烧 PHP 进程。用 403 而不是 404：404 会让扫描器
# 以为路径不存在而继续试别的，403 明确告诉它这里被拦了。
location = /wp-admin/install.php {
    deny all;
    access_log off;
    return 403;
}
```

放在站点配置的 `server` 块里，`nginx -t` 通过后 reload。

## 组件健康

看板顶部有一栏红绿灯，回答"每个安全组件还活着吗"：

| 行 | 红/黄/绿的含义 |
|---|---|
| 数据目录 | 目录不存在 / — / 正常 |
| 日志采集 | stats.json 缺失或超 30 分钟未更新 / 超 15 分钟 / 正常 |
| fail2ban 状态 | — / status.json 缺失或超 30 分钟 / 正常 |
| 封禁下发 | 从未跑过、上次失败、或超 5 分钟未跑 / — / 正常 |
| nginx 接入 | **deny.conf 没被任何配置 include** / 未检测 / 已接入 |
| 封禁一致性 | — / 应有条目与实际下发对不上 / 一致 |

"nginx 接入"这一行是重点：`export.sh` 只能保证 `deny.conf` 写对了，
真正让 403 生效的是站点配置里那句 `include`。`install.sh` 会自动检测并补上，
检测结果写在 `state/nginx.json`；没接上时看板直接报红，不会假装已生效。

## 已知局限

- **下发有 60–120 秒延迟**。检测 5 分钟一轮、导出 60 秒一轮，不是实时阻断。
- **reload 后 1–3 秒窗口旧 worker 仍在服务**，封禁生效有抖动。
- **首次全量解析慢**。日志到千万行级别需要改成按月归档。
- **手工名单要 SSH**。后台改不了 `manual.txt`，这是有意的——root 和 www 的权限边界不打通。
- **fail2ban 只读**。看板能看不能改，解封要 `fail2ban-client set <jail> unbanip`。
- **不做慢扫描与 DoS 判定**。这两类需要 `$request_time` 和连接数，
  当前日志格式里没有；要做得先改 nginx 的 `log_format`。

## 测试

```bash
bash tests/run_all.sh          # Linux / macOS / WSL / Git Bash
powershell -File tests/run_all.ps1   # Windows
```

不需要 WordPress、nginx 或真实日志。详见 [tests/README.md](tests/README.md)。

## License

MIT
