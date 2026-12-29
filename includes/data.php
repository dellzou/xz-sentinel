<?php
/**
 * 数据读取与黑名单读写。
 *
 * 所有数据都在 /www/server/sentinel/（web 根之外），插件只读文件、不碰数据库。
 * 写入只有一处：admin.json —— 后台手工录入的黑名单。
 *
 * 为什么不用 wp_options：这些数据由 root 侧的定时任务生成，插件重启/迁移
 * 都不该丢；放文件里，SSH 和后台看到的是同一份。
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * 数据目录。可用 wp-config.php 覆盖。
 */
function xzs_base(): string
{
    $dir = defined('XZ_SENTINEL_BASE') ? XZ_SENTINEL_BASE : '/www/server/sentinel';
    return rtrim($dir, '/\\');
}

function xzs_path(string $name): string
{
    return xzs_base() . '/' . $name;
}

/**
 * 只读 JSON。文件不存在、无权限、格式错误一律返回默认值，不抛异常。
 */
function xzs_read_json(string $name): array
{
    $file = xzs_path($name);
    if (!is_readable($file)) {
        return [];
    }
    $raw = @file_get_contents($file);
    if ($raw === false || $raw === '') {
        return [];
    }
    $data = json_decode($raw, true);
    return is_array($data) ? $data : [];
}

/**
 * 环境诊断。
 *
 * 为什么需要：open_basedir 挡住访问时，file_exists() 只会返回 false，
 * 看起来和"文件不存在"一模一样。宝塔默认给站点加 open_basedir
 * （/path/to/wordpress/:/tmp/），数据目录在站点外，PHP 就读不到。
 * 不区分这两者，排障方向会完全跑偏。
 */
function xzs_diag(): array
{
    $base = xzs_base();
    $ob = (string) ini_get('open_basedir');
    $blocked = false;

    if ($ob !== '') {
        $blocked = true;
        foreach (explode(PATH_SEPARATOR, $ob) as $p) {
            $p = rtrim(trim($p), '/\\');
            if ($p === '') {
                continue;
            }
            // 数据目录等于 open_basedir 之一，或在其下
            if ($base === $p || strpos($base . '/', $p . '/') === 0) {
                $blocked = false;
                break;
            }
        }
    }

    return [
        'base'           => $base,
        'open_basedir'   => $ob,
        'blocked'        => $blocked,
        'dir_exists'     => !$blocked && is_dir($base),
        'stats_exists'   => !$blocked && file_exists($base . '/stats.json'),
        'admin_writable' => !$blocked && is_writable($base . '/admin.json'),
        'stats_age'      => xzs_stats_age(),
    ];
}

/**
 * 统计文件是否新鲜。超过 N 秒没更新说明定时任务没跑。
 */
function xzs_stats_age(): int
{
    $file = xzs_path('stats.json');
    if (!@file_exists($file)) {
        return -1;
    }
    return max(0, time() - (int) @filemtime($file));
}

/**
 * 手工黑名单（admin.json）。插件唯一会写的文件。
 */
function xzs_admin_bans(): array
{
    $d = xzs_read_json('admin.json');
    $list = isset($d['bans']) && is_array($d['bans']) ? $d['bans'] : [];
    $out = [];
    foreach ($list as $it) {
        $ip = isset($it['ip']) ? trim((string) $it['ip']) : '';
        if ($ip === '') {
            continue;
        }
        $out[$ip] = [
            'ip'      => $ip,
            'reason'  => isset($it['reason']) ? (string) $it['reason'] : '',
            'added_at' => isset($it['added_at']) ? (string) $it['added_at'] : '',
        ];
    }
    return $out;
}

/**
 * SSH 维护的 manual.txt，只读展示用。
 */
function xzs_manual_bans(): array
{
    $file = xzs_path('manual.txt');
    if (!is_readable($file)) {
        return [];
    }
    $out = [];
    foreach (file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $line = trim(explode('#', $line, 2)[0]);
        if ($line !== '') {
            $out[$line] = true;
        }
    }
    return $out;
}

/**
 * nginx 实际生效的封禁列表（deny.conf 的解析结果）。
 */
function xzs_active_bans(): array
{
    $file = xzs_path('deny.conf');
    if (!is_readable($file)) {
        return [];
    }
    $out = [];
    foreach (file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        if (preg_match('/^\s*deny\s+(\S+);/', $line, $m)) {
            $out[] = $m[1];
        }
    }
    return $out;
}

/**
 * deny.conf 的内容摘要，用于"实际下发"与"应有内容"的差异检测。
 */
function xzs_deny_snapshot(): array
{
    $list = xzs_active_bans();
    $norm = [];
    foreach ($list as $raw) {
        $n = xzs_norm_cidr($raw);
        if ($n !== null) {
            $norm[$n] = true;
        }
    }
    $mtime = @filemtime(xzs_path('deny.conf'));
    return [
        'entries' => $list,
        'norm'    => $norm,
        'count'   => count($list),
        'mtime'   => $mtime ? (int) $mtime : -1,
        'age'     => $mtime ? max(0, time() - (int) $mtime) : -1,
    ];
}

/**
 * 某个 IP/CIDR 是否已被 deny.conf 覆盖。
 *
 * 先按规范化后精确匹配（最常见），再看是否落在某条更宽的网段里
 * （允许手工在 deny.conf 里写 1.2.3.0/24 覆盖单条 1.2.3.4）。
 */
function xzs_ip_covered(string $ip, array $norm_active): bool
{
    $n = xzs_norm_cidr($ip);
    if ($n === null) {
        return false;
    }
    if (isset($norm_active[$n])) {
        return true;
    }

    $bin = @inet_pton(explode('/', $n, 2)[0]);
    if ($bin === false) {
        return false;
    }
    $len = strlen($bin);

    foreach ($norm_active as $net => $_) {
        [$base, $prefix] = explode('/', $net, 2);
        $prefix = (int) $prefix;
        if ($prefix === 0) {
            continue; // /0 不参与覆盖判定，避免"全封了"的假象
        }
        $b = @inet_pton($base);
        if ($b === false || strlen($b) !== $len) {
            continue;
        }
        $full = intdiv($prefix, 8);
        $rem = $prefix % 8;
        $match = true;
        for ($i = 0; $i < $len; $i++) {
            if ($i < $full) {
                if ($bin[$i] !== $b[$i]) {
                    $match = false;
                    break;
                }
            } elseif ($i === $full && $rem > 0) {
                $mask = (0xFF << (8 - $rem)) & 0xFF;
                if ((ord($bin[$i]) & $mask) !== (ord($b[$i]) & $mask)) {
                    $match = false;
                }
                break;
            } else {
                break;
            }
        }
        if ($match) {
            return true;
        }
    }
    return false;
}

/**
 * 合并后的封禁视图：后台录入 + SSH 手工 + 仅显示"已生效但来源未知"的。
 *
 * 返回每项：ip / source(admin|manual|auto) / reason / added_at / active
 */
function xzs_ban_rows(): array
{
    $admin  = xzs_admin_bans();
    $manual = xzs_manual_bans();
    $snap   = xzs_deny_snapshot();
    $active = $snap['norm'];
    $ignored = xzs_ignored_bans();

    $rows = [];
    $haveNorm = [];
    foreach ($admin as $ip => $it) {
        $n = xzs_norm_cidr($ip);
        if ($n !== null && isset($ignored[$n])) {
            continue;
        }
        $rows[$ip] = [
            'ip'       => $ip,
            'source'   => 'admin',
            'reason'   => $it['reason'],
            'added_at' => $it['added_at'],
            'active'   => xzs_ip_covered($ip, $active),
        ];
        if ($n !== null) {
            $haveNorm[$n] = true;
        }
    }
    foreach ($manual as $ip => $_) {
        if (isset($rows[$ip])) {
            continue;
        }
        $n = xzs_norm_cidr($ip);
        $rows[$ip] = [
            'ip'       => $ip,
            'source'   => 'manual',
            'reason'   => 'SSH 手工维护',
            'added_at' => '',
            'active'   => xzs_ip_covered($ip, $active),
        ];
        if ($n !== null) {
            $haveNorm[$n] = true;
        }
    }
    // deny.conf 里有、但上面两路都找不到来源的。
    //
    // v0.6.0 之后这里剩下的基本都是腾讯云告警过来的 IP —— 大头都是。它们
    // 由 xzs_cloud() 那一路认领，标成 source=cloud，理由用腾讯云的原话
    // （攻击次数、漏洞名、端口）。认不出来的（手工改过 deny.conf、或历史
    // 遗留）才落到 source=auto。
    $cloudReasons = [];
    foreach (xzs_cloud()['events'] as $ev) {
        $n = xzs_norm_cidr((string) ($ev['ip'] ?? ''));
        if ($n !== null) {
            $cloudReasons[$n] = xzs_cloud_reason($ev);
        }
    }

    foreach ($snap['entries'] as $raw) {
        $norm = xzs_norm_cidr($raw);
        if ($norm === null) {
            continue;
        }
        // 已收录的条目（按规范化后判断），别把 1.2.3.4 和 1.2.3.4/32 当两条
        $known = false;
        foreach ($rows as $r) {
            if (xzs_norm_cidr($r['ip']) === $norm) {
                $known = true;
                break;
            }
        }
        if ($known) {
            continue;
        }
        if (isset($ignored[$norm])) {
            continue;
        }
        $bare = preg_replace('#/(32|128)$#', '', $norm);
        if (isset($cloudReasons[$norm])) {
            $rows[$bare] = [
                'ip'       => $bare,
                'source'   => 'cloud',
                'reason'   => $cloudReasons[$norm],
                'added_at' => '',
                'active'   => true,
            ];
            $haveNorm[$norm] = true;
            continue;
        }
        $rows[$bare] = [
            'ip'       => $bare,
            'source'   => 'auto',
            'reason'   => '来源未知（手工改过 deny.conf 或历史遗留）',
            'added_at' => '',
            'active'   => true,
        ];
        $haveNorm[$norm] = true;
    }

    // 网页刚导入、还没来得及写进 deny.conf 的腾讯云来源 IP 也直接列进黑名单，
    // 这样导入后立刻能在「黑名单」里按「腾讯云告警」来源看到并管理它们。
    foreach (xzs_cloud()['events'] as $ev) {
        $ip = trim((string) ($ev['ip'] ?? ''));
        $n = xzs_norm_cidr($ip);
        if ($n === null || isset($haveNorm[$n]) || isset($ignored[$n])) {
            continue;
        }
        if (xzs_is_reserved($n)) {
            continue;
        }
        $bare = preg_replace('#/(32|128)$#', '', $n);
        if (isset($rows[$bare])) {
            continue;
        }
        $rows[$bare] = [
            'ip'       => $bare,
            'source'   => 'cloud',
            'reason'   => xzs_cloud_reason($ev),
            'added_at' => '',
            'active'   => false,
        ];
        $haveNorm[$n] = true;
    }

    return array_values($rows);
}

/**
 * 腾讯云主机安全的告警（cloud.py 产出）。
 *
 * 这份文件和 stats.json 是完全不同的东西：stats.json 是本机 nginx 日志
 * "看见"的，cloud.json 是腾讯云在主机侧"看见"的。两者互补——
 * 日志看不见 8090 之外被拦下的流量（那边 access_log off）、也看不见
 * 根本没走到 nginx 的探测；腾讯云则没有封禁能力。面板把两者并排，
 * 才说明"检测到了什么"和"封住了什么"。
 *
 * 返回 {updated_at, updated_human, source, keep_days, events[], total, ips}
 */
function xzs_cloud(): array
{
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }

    $d = xzs_read_json('cloud.json');
    $events = isset($d['events']) && is_array($d['events']) ? $d['events'] : [];

    // 合并网页导入暂存（web-cloud.json，www 写）：cloud.py 归档前，新导入的告警
    // 在这里就能展示和计入「应有封禁」。两边按 IP 取 max(count) 而不是相加——
    // 因为 cloud.py 归档后同一份事件同时存在于两个文件里，相加会把次数翻倍。
    $web = xzs_read_json('web-cloud.json');
    $webEvents = isset($web['events']) && is_array($web['events']) ? $web['events'] : [];
    $webUt = (int) ($web['updated_at'] ?? 0);
    if ($webEvents) {
        $byIp = [];
        foreach ($events as $e) {
            if (is_array($e) && !empty($e['ip'])) {
                $byIp[(string) $e['ip']] = $e;
            }
        }
        foreach ($webEvents as $w) {
            if (!is_array($w) || empty($w['ip'])) {
                continue;
            }
            $ip = (string) $w['ip'];
            if (!isset($byIp[$ip])) {
                $byIp[$ip] = $w;
                continue;
            }
            $m = $byIp[$ip];
            $m['count'] = max((int) ($m['count'] ?? 0), (int) ($w['count'] ?? 0));
            $m['ports'] = array_values(array_unique(array_merge((array) ($m['ports'] ?? []), (array) ($w['ports'] ?? []))));
            $m['vulns'] = array_values(array_unique(array_merge((array) ($m['vulns'] ?? []), (array) ($w['vulns'] ?? []))));
            if (strcmp((string) ($w['last'] ?? ''), (string) ($m['last'] ?? '')) > 0) {
                $m['last'] = (string) $w['last'];
            }
            $wf = (string) ($w['first'] ?? '');
            if ($wf !== '' && ((string) ($m['first'] ?? '') === '' || $wf < (string) $m['first'])) {
                $m['first'] = $wf;
            }
            $byIp[$ip] = $m;
        }
        $events = array_values($byIp);
    }

    $out = [];
    $total = 0;
    $ips = [];
    foreach ($events as $e) {
        if (!is_array($e)) {
            continue;
        }
        $ip = trim((string) ($e['ip'] ?? ''));
        if ($ip === '') {
            continue;
        }
        $cnt = (int) ($e['count'] ?? 0);
        $total += $cnt;
        $ips[] = $ip;
        $out[] = [
            'ip'       => $ip,
            'count'    => $cnt,
            'first'    => (string) ($e['first'] ?? ''),
            'last'     => (string) ($e['last'] ?? ''),
            'ports'    => array_values(array_filter((array) ($e['ports'] ?? []), 'strlen')),
            'vulns'    => array_values(array_filter((array) ($e['vulns'] ?? []), 'strlen')),
            'location' => (string) ($e['location'] ?? ''),
            'type'     => (string) ($e['type'] ?? ''),
        ];
    }

    $ut = (int) ($d['updated_at'] ?? 0);
    if ($webEvents && $webUt > $ut) {
        $ut = $webUt;
    }
    $cache = [
        'updated_at'    => $ut,
        'updated_human' => (string) ($d['updated_human'] ?? ''),
        'age'           => $ut > 0 ? max(0, time() - $ut) : -1,
        'source'        => (string) ($d['source'] ?? ''),
        'keep_days'     => (int) ($d['keep_days'] ?? 0),
        'events'        => $out,
        'total'         => $total,
        'ips'           => $ips,
        'count'         => count($out),
    ];
    return $cache;
}

/**
 * 把一条腾讯云告警压成一句人话，给黑名单表的"理由"列用。
 *
 * 云上的理由是从控制台复制不出来的——告警列表里只有"Laravel framework
 * 信息泄露"这种漏洞名，管理员过两个月回头看 deny.conf，认不出这条 IP 为什么
 * 在名单里。这里把次数、漏洞名、端口拼成一句，让每条封禁自带出处。
 *
 * 输出例：腾讯云：攻击 359 次，Laravel framework信息泄露(CVE-2017-16894)，端口 80/8090
 */
function xzs_cloud_reason(array $ev): string
{
    $cnt = (int) ($ev['count'] ?? 0);
    $parts = [];
    if ($cnt > 0) {
        $parts[] = '攻击 ' . $cnt . ' 次';
    }
    $vulns = array_values(array_filter((array) ($ev['vulns'] ?? []), 'strlen'));
    if ($vulns) {
        $v = (string) $vulns[0];
        if (count($vulns) > 1) {
            $v .= ' 等 ' . count($vulns) . ' 项';
        }
        $parts[] = $v;
    }
    $ports = array_values(array_filter((array) ($ev['ports'] ?? []), 'strlen'));
    if ($ports) {
        $parts[] = '端口 ' . implode('/', array_slice($ports, 0, 4));
    }
    if (!$parts) {
        return '腾讯云主机安全告警';
    }
    return '腾讯云：' . implode('，', $parts);
}

/**
 * 腾讯云告警里"还没落地"的那部分。
 *
 * 这是整个改造要回答的问题：腾讯云报了 192 条、106 个来源 IP，
 * 到底有几个真的被 nginx 挡住了？不是"面板上显示已封禁"，
 * 而是 deny.conf 里确实有、且 nginx 确实 include 了它。
 */
function xzs_cloud_gap(): array
{
    $cloud = xzs_cloud();
    $snap  = xzs_deny_snapshot();
    $have  = $snap['norm'];

    $landed = [];
    $missing = [];
    foreach ($cloud['ips'] as $ip) {
        if (xzs_ip_covered($ip, $have)) {
            $landed[] = $ip;
        } else {
            $missing[] = $ip;
        }
    }

    return [
        'total'   => $cloud['count'],
        'landed'  => count($landed),
        'missing' => $missing,
        'landed_ips' => $landed,
    ];
}

/**
 * fail2ban 的状态（由 root 侧定时导出）。所有 jail 封禁 IP 去重合并。
 */function xzs_f2b(): array
{
    $d = xzs_read_json('status.json');
    $ips = [];
    $jails = isset($d['jails']) && is_array($d['jails']) ? $d['jails'] : [];
    foreach ($jails as $j) {
        foreach ((array) ($j['ips'] ?? []) as $ip) {
            $ip = trim((string) $ip);
            if ($ip !== '') {
                $ips[$ip][] = (string) ($j['jail'] ?? '');
            }
        }
    }
    return [
        'generated_at' => $d['generated_at'] ?? '',
        'jails'        => $jails,
        'ips'          => $ips,
        'total_banned' => (int) ($d['total_banned'] ?? 0),
    ];
}

/**
 * 单个 IP 的封禁状态。给"今日攻击来源"这类列表用，一眼看出封没封。
 *
 * 为什么要分三层看：封禁在这套架构里是三个独立的地方——
 *   nginx   deny.conf（读 deny.conf 反查，含被更宽网段覆盖的情况）
 *   fail2ban iptables（读 status.json 里各 jail 的 Banned IP list）
 *   名单     admin.json / manual.txt（写进去了但还没下发）
 * 只看其中一层都会误判：加了黑名单但 export 没跑，就是"待下发"，
 * 而不是"已封禁"。
 *
 * 返回：state(blocked|pending|none) / label / cls(ok|warn|off) / by(数组)
 */
function xzs_ban_status(string $ip): array
{
    $ip = trim($ip);
    if ($ip === '') {
        return ['state' => 'none', 'label' => '—', 'cls' => 'off', 'by' => []];
    }

    // 一次请求里会把这张表渲染 50 行，快照/名单只读一次就够。
    static $snap = null, $f2bIps = null, $adminNets = null, $manualNets = null;
    if ($snap === null) {
        $snap = xzs_deny_snapshot();
        $f2bIps = xzs_f2b()['ips'];

        $adminNets = [];
        foreach (array_keys(xzs_admin_bans()) as $b) {
            $n = xzs_norm_cidr($b);
            if ($n !== null) {
                $adminNets[$n] = true;
            }
        }
        $manualNets = [];
        foreach (array_keys(xzs_manual_bans()) as $b) {
            $n = xzs_norm_cidr($b);
            if ($n !== null) {
                $manualNets[$n] = true;
            }
        }
    }

    $by = [];

    // 1) nginx 层：deny.conf 实际下发的名单
    if (xzs_ip_covered($ip, $snap['norm'])) {
        $by[] = 'nginx';
    }

    // 2) fail2ban 层：各 jail 当前封禁的 IP
    if (isset($f2bIps[$ip])) {
        $by[] = 'fail2ban';
    }

    if ($by) {
        return [
            'state' => 'blocked',
            'label' => '已封禁 · ' . implode(' + ', $by),
            'cls'   => 'ok',
            'by'    => $by,
        ];
    }

    // 3) 写进了名单但 deny.conf 里还没有 —— 最多 60 秒后生效
    $norm = xzs_norm_cidr($ip);
    if ($norm !== null) {
        if (isset($adminNets[$norm])) {
            return ['state' => 'pending', 'label' => '待下发', 'cls' => 'warn', 'by' => ['admin']];
        }
        if (isset($manualNets[$norm])) {
            return ['state' => 'pending', 'label' => '待下发', 'cls' => 'warn', 'by' => ['manual']];
        }
    }

    return ['state' => 'none', 'label' => '未封禁', 'cls' => 'off', 'by' => []];
}

/**
 * 保留地址（回环 / 内网 / 链路本地 / 组播 / 保留段）。
 *
 * 与 stats.py 的 NEVER_AUTOBAN_NETS、export.sh 的 RESERVED_V4/V6 同口径。
 * 三处都要改：这是"127.0.0.1 被封"事故的三道防线。
 *
 * 面板用它做提示——手动封这些地址时弹确认，说明后果（封 127.0.0.1
 * 会让本机所有请求 403，wp-cron / 健康检查全废）。
 * 不是禁止（root 有权封内网），只是提醒。
 */
function xzs_reserved_nets(): array
{
    static $nets = null;
    if ($nets !== null) {
        return $nets;
    }
    $v4 = [
        '127.0.0.0/8', '0.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12',
        '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10',
        '224.0.0.0/4', '240.0.0.0/4',
    ];
    $v6 = ['::1/128', '::/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'];

    $nets = [];
    foreach (array_merge($v4, $v6) as $c) {
        $n = xzs_norm_cidr($c);
        if ($n !== null) {
            $nets[] = $n;
        }
    }
    return $nets;
}

/**
 * 这个 IP/CIDR 是否落在保留地址里（整体或部分）。
 */
function xzs_is_reserved(string $ip): bool
{
    $norm = xzs_norm_cidr($ip);
    if ($norm === null) {
        return false;
    }
    $bin = @inet_pton(explode('/', $norm, 2)[0]);
    if ($bin === false) {
        return false;
    }
    // 判断"是否被任一保留网段覆盖"，或"是否包含某个保留网段的起点"
    $probe = [$norm => true];
    foreach (xzs_reserved_nets() as $r) {
        // 目标被保留网段覆盖
        if (xzs_ip_covered($norm, [$r => true])) {
            return true;
        }
        // 目标网段包含了保留网段（例如 0.0.0.0/1 覆盖 127/8）
        if (xzs_ip_covered($r, $probe)) {
            return true;
        }
    }
    return false;
}

/**
 * 把 IP / CIDR 规范成 "网络地址/前缀长度"，与 python 的 ipaddress.ip_network()
 * 同一口径。无法解析返回 null。
 *
 * 为什么要规范：export.sh 用 ipaddress 规范化后再写 deny.conf，所以
 * "1.2.3.4/24" 落地成 "1.2.3.0/24"、"2001:db8::1" 落地成 "2001:db8::1/128"。
 * 面板若拿用户原始输入去比对，这两种写法永远匹配不上，会一直显示"等待下发"。
 */
function xzs_norm_cidr(string $s): ?string
{
    $s = trim($s);
    if ($s === '') {
        return null;
    }

    $mask = null;
    if (strpos($s, '/') !== false) {
        [$ip, $m] = explode('/', $s, 2);
        if ($m === '' || !ctype_digit($m)) {
            return null;
        }
        $mask = (int) $m;
    } else {
        $ip = $s;
    }

    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        return null;
    }

    $is6 = strpos($ip, ':') !== false;
    $max = $is6 ? 128 : 32;
    if ($mask === null) {
        $mask = $max;
    }
    if ($mask < 0 || $mask > $max) {
        return null;
    }

    $bin = inet_pton($ip);
    if ($bin === false) {
        return null;
    }

    // 主机位清零
    $len = strlen($bin);
    $full = intdiv($mask, 8);
    $rem = $mask % 8;
    $out = '';
    for ($i = 0; $i < $len; $i++) {
        if ($i < $full) {
            $out .= $bin[$i];
        } elseif ($i === $full) {
            $keep = $rem === 0 ? 0 : ((0xFF << (8 - $rem)) & 0xFF);
            $out .= chr(ord($bin[$i]) & $keep);
        } else {
            $out .= "\0";
        }
    }

    $net = inet_ntop($out);
    if ($net === false) {
        return null;
    }
    return $net . '/' . $mask;
}

/**
 * 校验 IP 或 CIDR。与 export.sh 的 python 校验保持同样口径。
 *
 * export.sh 会丢弃 v4 前缀 < 8、v6 前缀 < 32 的条目（防手滑把整段公网封掉）。
 * 这里必须用同样的下限，否则后台提示"已加入"，实际被 export 静默丢掉，
 * 用户以为封上了。
 */
function xzs_valid_ip(string $s): bool
{
    $norm = xzs_norm_cidr($s);
    if ($norm === null) {
        return false;
    }
    $prefix = (int) substr($norm, strrpos($norm, '/') + 1);
    $is6 = strpos($norm, ':') !== false;
    return $is6 ? $prefix >= 32 : $prefix >= 8;
}

/**
 * 写入 admin.json。www 对文件有写权限、对目录没有，所以只能就地写。
 *
 * 用 LOCK_EX 防止两个请求同时写坏文件。代价是并发写可能丢一条（后写覆盖），
 * 单管理员场景可接受。
 */
function xzs_write_admin(array $bans): bool
{
    $file = xzs_path('admin.json');
    $payload = wp_json_encode(
        ['bans' => array_values($bans)],
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
    );
    if ($payload === false) {
        return false;
    }
    $ok = @file_put_contents($file, $payload . "\n", LOCK_EX);
    if ($ok === false) {
        return false;
    }
    @chmod($file, 0644);
    return true;
}

function xzs_add_ban(string $ip, string $reason): array
{
    $ip = trim($ip);
    if (!xzs_valid_ip($ip)) {
        return ['ok' => false, 'msg' => 'IP 或 CIDR 格式不正确（IPv4 前缀不小于 /8，IPv6 不小于 /32）'];
    }
    // 存规范化后的写法，保证 admin.json 与 deny.conf 一一对得上
    $norm = xzs_norm_cidr($ip);
    $ip = $norm !== null ? $norm : $ip;

    $bans = xzs_admin_bans();
    if (isset($bans[$ip])) {
        return ['ok' => false, 'msg' => '该 IP 已在列表中'];
    }
    $bans[$ip] = [
        'ip'       => $ip,
        'reason'   => mb_substr(trim($reason), 0, 120),
        'added_at' => current_time('mysql'),
    ];
    if (!xzs_write_admin($bans)) {
        return ['ok' => false, 'msg' => '写入失败，检查 admin.json 权限'];
    }
    // 若之前在腾讯云来源里被点过「解除」（进了忽略名单），手动封回时取消豁免
    $ign = xzs_ignored_bans();
    if ($norm !== null && isset($ign[$norm])) {
        unset($ign[$norm]);
        xzs_write_ignored(array_keys($ign));
    }
    return ['ok' => true, 'msg' => '已加入黑名单，几秒内下发（兜底 60 秒）'];
}

/**
 * 当前访问者的 IP（在反代后面时取 X-Forwarded-For 的首个）。
 */
function xzs_client_ip(): string
{
    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'REMOTE_ADDR'] as $k) {
        if (!empty($_SERVER[$k])) {
            $v = (string) $_SERVER[$k];
            // XFF 可能是 "client, proxy1, proxy2"，只取第一个
            $v = trim(explode(',', $v)[0]);
            if (filter_var($v, FILTER_VALIDATE_IP) !== false) {
                return $v;
            }
        }
    }
    return '';
}

/**
 * 站点主人自己的 IP 白名单。
 *
 * 两处来源合并：wp-config.php 里的常量 XZ_SELF_IPS（逗号分隔），
 * 以及数据目录下的 self.txt（一行一个，SSH 可改，不必动 wp-config）。
 * 这两个都不需要 www 可写，避免被提权路径改写。
 */
function xzs_self_ips(): array
{
    $out = [];

    if (defined('XZ_SELF_IPS') && XZ_SELF_IPS) {
        foreach (explode(',', (string) XZ_SELF_IPS) as $one) {
            $n = xzs_norm_cidr(trim($one));
            if ($n !== null) {
                $out[$n] = true;
            }
        }
    }

    $file = xzs_path('self.txt');
    if (is_readable($file)) {
        foreach (file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $line = trim(explode('#', $line, 2)[0]);
            if ($line === '') {
                continue;
            }
            $n = xzs_norm_cidr($line);
            if ($n !== null) {
                $out[$n] = true;
            }
        }
    }

    return array_keys($out);
}

/**
 * 这个 IP 是否会封到「自己」——命中自身白名单、或就是当前访问者。
 *
 * 返回 null 表示安全；否则返回一句人话说明为什么危险，给前端做二次确认。
 */
function xzs_self_lock_reason(string $ip): ?string
{
    $norm = xzs_norm_cidr($ip);
    if ($norm === null) {
        return null;
    }

    // 保留地址优先：封 127.0.0.1 的后果比封"自己"更严重——本机上所有
    // 请求（wp-cron、健康检查、宝塔探活、任何 curl 自己的脚本）全部 403。
    // 2026-11-27 就是这么被封的，而且是被自动封禁封的。
    if (xzs_is_reserved($ip)) {
        $why = strpos($norm, ':') !== false
            ? '这条是 IPv6 保留地址（回环 / 内网 / 链路本地）'
            : '这条是 IPv4 保留地址（回环 / 内网 / 链路本地）';
        return $why . '。封掉它会让服务器上的本机请求全部失败'
            . '（wp-cron、健康检查、任何 curl 自己的脚本都会 403），'
            . '而且自动封禁不会回收它。确定要封吗？';
    }

    $me = xzs_client_ip();
    if ($me !== '' && xzs_ip_covered($me, [$norm => true])) {
        return sprintf('你当前的 IP（%s）就在这个范围内，封禁后你会立刻无法访问后台。', $me);
    }

    foreach (xzs_self_ips() as $self) {
        // 双向都要判：
        //   a) 要封的目标落在自己的网段里（封 198.51.100.55，而 /24 是自己的）
        //   b) 自己的某个 IP 落在要封的网段里（封 203.0.113.0/24，自己在其内）
        // 只判一个方向会漏掉另一半。
        if (xzs_ip_covered($norm, [$self => true]) || xzs_ip_covered($self, [$norm => true])) {
            return sprintf('这条范围与你自己登记的 IP（%s）有重叠，封禁后你可能被锁在门外。', $self);
        }
    }

    return null;
}

function xzs_remove_ban(string $ip): array
{
    $ip = trim($ip);
    $bans = xzs_admin_bans();
    $target = xzs_norm_cidr($ip);
    $removedAdmin = false;

    if (isset($bans[$ip])) {
        unset($bans[$ip]);
        $removedAdmin = true;
    } else {
        $hit = null;
        foreach ($bans as $k => $_) {
            if ($target !== null && xzs_norm_cidr($k) === $target) {
                $hit = $k;
                break;
            }
        }
        if ($hit !== null) {
            unset($bans[$hit]);
            $removedAdmin = true;
        }
    }

    if ($removedAdmin && !xzs_write_admin($bans)) {
        return ['ok' => false, 'msg' => '写入 admin.json 失败，检查文件权限'];
    }

    // 腾讯云来源（cloud.json / web-cloud.json）由 root 或暂存区持有，不能靠删 admin.json 去掉。
    // 统一把目标写进 unban-ignore.json（www 可写），export.sh 与全端口 ipset 同步时都会跳过它。
    $norm = $target !== null ? $target : $ip;
    if (!xzs_valid_ip($norm)) {
        return ['ok' => false, 'msg' => 'IP 格式不正确'];
    }
    foreach (xzs_manual_bans() as $mip => $_) {
        $mn = xzs_norm_cidr($mip);
        if ($mn !== null && ($mn === $norm || xzs_ip_covered($norm, [$mn => true]))) {
            return ['ok' => false, 'msg' => '该 IP 由 manual.txt（SSH 手工）维护，请在服务器上编辑 manual.txt 移除'];
        }
    }

    $ign = xzs_ignored_bans();
    if (!$removedAdmin && isset($ign[$norm])) {
        return ['ok' => false, 'msg' => '该 IP 已处于解封忽略状态'];
    }
    $ign[$norm] = $norm;
    if (!xzs_write_ignored(array_keys($ign))) {
        return ['ok' => false, 'msg' => '写入 unban-ignore.json 失败：请运行新版 bin/install.sh 初始化文件权限'];
    }

    return ['ok' => true, 'msg' => '已解除并加入豁免名单，几秒内从 nginx 与全端口防火墙撤除'];
}

/* ------------------------------------------------------------------ 解封豁免与封禁范围 */

/** 读取 unban-ignore.json，返回 [规范 CIDR => 规范 CIDR] */
function xzs_ignored_bans(): array
{
    $d = xzs_read_json('unban-ignore.json');
    $list = isset($d['bans']) && is_array($d['bans']) ? $d['bans'] : [];
    $out = [];
    foreach ($list as $it) {
        $s = is_array($it) ? (string) ($it['ip'] ?? '') : (string) $it;
        $n = xzs_norm_cidr(trim($s));
        if ($n !== null) {
            $out[$n] = $n;
        }
    }
    return $out;
}

/** 就地写 unban-ignore.json（www 对目录无写权限，只能改预建文件） */
function xzs_write_ignored(array $normList): bool
{
    $bans = [];
    foreach ($normList as $n) {
        $n = trim((string) $n);
        if ($n !== '') {
            $bans[] = ['ip' => $n];
        }
    }
    $json = wp_json_encode(['bans' => $bans], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($json === false) {
        return false;
    }
    return @file_put_contents(xzs_path('unban-ignore.json'), $json . "\n", LOCK_EX) !== false;
}

/** 封禁范围策略：all = 全端口（nginx + iptables/ipset），web = 仅网站端口（nginx deny.conf） */
function xzs_policy(): array
{
    $d = xzs_read_json('policy.json');
    $scope = (string) ($d['scope'] ?? 'all');
    if (!in_array($scope, ['all', 'web'], true)) {
        $scope = 'all';
    }
    return [
        'scope'         => $scope,
        'updated_at'    => (int) ($d['updated_at'] ?? 0),
        'updated_human' => (string) ($d['updated_human'] ?? ''),
    ];
}

/** 写 policy.json（就地 LOCK_EX；改文件本身会被 xz-sentinel-kick.path 监听到并立即下发） */
function xzs_save_policy(string $scope): array
{
    if (!in_array($scope, ['all', 'web'], true)) {
        return ['ok' => false, 'msg' => '未知的封禁范围'];
    }
    $json = wp_json_encode([
        'scope'         => $scope,
        'updated_at'    => time(),
        'updated_human' => current_time('mysql'),
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $ok = @file_put_contents(xzs_path('policy.json'), $json . "\n", LOCK_EX);
    if ($ok === false) {
        return ['ok' => false, 'msg' => '写入 policy.json 失败：请运行新版 bin/install.sh 初始化文件权限'];
    }
    @chmod(xzs_path('policy.json'), 0644);
    return ['ok' => true, 'msg' => $scope === 'all' ? '已切换为全端口封禁，正在下发' : '已切换为仅网站端口封禁，正在下发'];
}

/** 读取 scope.sh 自报的全端口封禁状态（state/scope.json） */
function xzs_scope_state(): array
{
    return xzs_state_json('scope.json');
}

/* ------------------------------------------------------------------ 组件健康 */

/**
 * 读脚本侧写的运行状态（export.sh / install.sh 落盘）。
 */
function xzs_state_json(string $name): array
{
    return xzs_read_json('state/' . $name);
}

/**
 * 核心差异检测：admin/manual/pending 里"应有"的封禁，deny.conf 里"实际"有没有。
 *
 * 这是闭环的关键一环——只看条目自己 active 不够，整体对不上时说明
 * export.sh 没跑、跑失败了、或者根本没被 nginx include。
 */
function xzs_deny_drift(): array
{
    $ignored = xzs_ignored_bans();
    $want = [];
    foreach (xzs_admin_bans() as $ip => $_) {
        $n = xzs_norm_cidr($ip);
        if ($n !== null && !isset($ignored[$n])) {
            $want[$n] = true;
        }
    }
    foreach (array_keys(xzs_manual_bans()) as $ip) {
        $n = xzs_norm_cidr($ip);
        if ($n !== null) {
            $want[$n] = true;
        }
    }
    // 腾讯云告警也是"应有"：只要告警里还有这个 IP，export.sh 每轮都会把它
    // 写进 deny.conf。它掉出来了就说明这一路没走通（cloud.json 没读上、
    // 合并被跳过），必须报出来，否则"检测到了但没封"会一直静默。
    foreach (xzs_cloud()['ips'] as $ip) {
        $n = xzs_norm_cidr($ip);
        if ($n !== null && !isset($ignored[$n])) {
            $want[$n] = true;
        }
    }
    // v0.6.0 起 pending.json 不再参与：本机不做自动封禁了，它已经不是一个
    // 封禁来源。历史条目在升级时迁进了 manual.txt，那是 root 手工名单，
    // 上面 manual 那一路已经覆盖。

    $have = xzs_deny_snapshot()['norm'];

    $missing = [];
    foreach ($want as $n => $_) {
        if (!xzs_ip_covered($n, $have)) {
            $missing[] = $n;
        }
    }
    return [
        'want'    => count($want),
        'have'    => count($have),
        'missing' => $missing,
    ];
}

/**
 * 安全组件红绿灯。
 *
 * 每一行回答一个问题："这个组件还活着吗？"——而不是等管理员去 SSH 跑
 * systemctl。返回 [{key,label,status(ok|warn|err),detail}]。
 */
function xzs_components(): array
{
    $out = [];
    $now = time();

    // 1) 数据目录
    $base = xzs_base();
    if (!is_dir($base)) {
        $out[] = ['key' => 'base', 'label' => '数据目录', 'status' => 'err',
                  'detail' => $base . ' 不存在，请运行 bin/install.sh'];
    } else {
        $out[] = ['key' => 'base', 'label' => '数据目录', 'status' => 'ok', 'detail' => $base];
    }

    // 2) 采集（stats.json）
    $age = xzs_stats_age();
    if ($age < 0) {
        $out[] = ['key' => 'collect', 'label' => '日志采集', 'status' => 'err',
                  'detail' => 'stats.json 不存在，xz-sentinel-collect.timer 未运行'];
    } elseif ($age > 1800) {
        $out[] = ['key' => 'collect', 'label' => '日志采集', 'status' => 'err',
                  'detail' => sprintf('已 %d 分钟未更新，timer 可能已停', (int) floor($age / 60))];
    } elseif ($age > 900) {
        $out[] = ['key' => 'collect', 'label' => '日志采集', 'status' => 'warn',
                  'detail' => sprintf('%d 分钟未更新（正常应 5 分钟一轮）', (int) floor($age / 60))];
    } else {
        $out[] = ['key' => 'collect', 'label' => '日志采集', 'status' => 'ok',
                  'detail' => sprintf('%d 秒前更新', $age)];
    }

    // 3) fail2ban 状态导出（status.json）
    $sfile = xzs_path('status.json');
    $sage = @file_exists($sfile) ? max(0, $now - (int) @filemtime($sfile)) : -1;
    if ($sage < 0) {
        $out[] = ['key' => 'f2b', 'label' => 'fail2ban 状态', 'status' => 'warn',
                  'detail' => 'status.json 不存在，可能未安装 fail2ban 或未跑 status.py'];
    } elseif ($sage > 1800) {
        $out[] = ['key' => 'f2b', 'label' => 'fail2ban 状态', 'status' => 'warn',
                  'detail' => sprintf('已 %d 分钟未更新，fail2ban 可能不可达', (int) floor($sage / 60))];
    } else {
        $out[] = ['key' => 'f2b', 'label' => 'fail2ban 状态', 'status' => 'ok',
                  'detail' => sprintf('%d 秒前更新', $sage)];
    }

    // 4) 下发（export.sh 自报的运行状态）
    $exp = xzs_state_json('export.json');
    if (!$exp) {
        $out[] = ['key' => 'export', 'label' => '封禁下发', 'status' => 'err',
                  'detail' => 'export.sh 从未成功运行，xz-sentinel-export.timer 未生效'];
    } else {
        $eat = isset($exp['at']) ? (int) $exp['at'] : 0;
        $eage = $eat > 0 ? max(0, $now - $eat) : -1;
        if (empty($exp['ok'])) {
            $out[] = ['key' => 'export', 'label' => '封禁下发', 'status' => 'err',
                      'detail' => '上次执行失败：' . (string) ($exp['error'] ?? '未知原因')];
        } elseif ($eage > 300) {
            $out[] = ['key' => 'export', 'label' => '封禁下发', 'status' => 'err',
                      'detail' => sprintf('已 %d 分钟未成功执行（应 60 秒一轮）', (int) floor($eage / 60))];
        } else {
            $out[] = ['key' => 'export', 'label' => '封禁下发', 'status' => 'ok',
                      'detail' => sprintf('%d 秒前执行，%d 条生效', $eage, (int) ($exp['entries'] ?? 0))];
        }
    }

    // 5) nginx 是否真的 include 了 deny.conf —— 决定"已生效"是不是真的
    $ng = xzs_state_json('nginx.json');
    if (!$ng) {
        $out[] = ['key' => 'nginx', 'label' => 'nginx 接入', 'status' => 'warn',
                  'detail' => '未检测到接入状态，重跑 bin/install.sh 可完成检测'];
    } elseif (empty($ng['include_found'])) {
        $out[] = ['key' => 'nginx', 'label' => 'nginx 接入', 'status' => 'err',
                  'detail' => 'deny.conf 未被任何 nginx 配置 include，封禁不会生效！'
                              . (string) ($ng['hint'] ?? '')];
    } else {
        $out[] = ['key' => 'nginx', 'label' => 'nginx 接入', 'status' => 'ok',
                  'detail' => (empty($ng['http_level']) ? '仅 server 级：' : 'http 级（全端口）：')
                              . (string) ($ng['site_conf'] ?? '')];
        if (empty($ng['http_level'])) {
            // 只接在某个 server 块里 → 8090/8444 那些独立端口根本没被保护，
            // 这种"看着封了其实没封"最容易让人误判，单独标出来。
            $out[count($out) - 1]['status'] = 'warn';
            $out[count($out) - 1]['detail'] .=
                '　— 只覆盖 WordPress 的 80/443，8090/8444/39010 不受保护，重跑 bin/install.sh 可改到 http 级';
        }
    }

    // 6) 腾讯云告警同步：检测在腾讯云，落地在本机，这一段断了就等于没防护
    $cloud = xzs_cloud();
    if ($cloud['age'] < 0) {
        $out[] = ['key' => 'cloud', 'label' => '腾讯云告警', 'status' => 'warn',
                  'detail' => 'cloud.json 不存在：把控制台导出的 xlsx 放进 '
                              . xzs_base() . '/cloud-inbox/，或配置密钥走 API'];
    } elseif ($cloud['age'] > 86400) {
        $out[] = ['key' => 'cloud', 'label' => '腾讯云告警', 'status' => 'warn',
                  'detail' => sprintf('已 %d 小时未更新（应 30 分钟一轮）', (int) floor($cloud['age'] / 3600))];
    } else {
        $gap = xzs_cloud_gap();
        $detail = sprintf('%d 个来源 IP / 共 %d 次，%d 秒前同步',
                          $cloud['count'], $cloud['total'], $cloud['age']);
        if ($gap['missing']) {
            $out[] = ['key' => 'cloud', 'label' => '腾讯云告警', 'status' => 'warn',
                      'detail' => $detail . sprintf('，其中 %d 个没落地', count($gap['missing']))];
        } else {
            $out[] = ['key' => 'cloud', 'label' => '腾讯云告警', 'status' => 'ok',
                      'detail' => $detail . '，全部已落地'];
        }
    }

    // 6.5) 全端口封禁范围（policy.json + scope.sh 自报的 state/scope.json）
    $pol = xzs_policy();
    $sc  = xzs_scope_state();
    if ($pol['scope'] === 'all') {
        if (!empty($sc) && !empty($sc['ok']) && !empty($sc['iptables_rule'])) {
            $out[] = ['key' => 'scope', 'label' => '全端口封禁', 'status' => 'ok',
                      'detail' => sprintf('已开启（nginx + iptables/ipset 全端口 DROP，%d 个网段）',
                                          (int) ($sc['set_entries'] ?? 0))];
        } else {
            $why = !empty($sc['error']) ? (string) $sc['error'] : '尚未检测到全端口防火墙规则生效';
            $out[] = ['key' => 'scope', 'label' => '全端口封禁', 'status' => 'warn',
                      'detail' => $why . '。重跑 bin/install.sh 安装 scope.sh 与 kick 监听'];
        }
    } else {
        $out[] = ['key' => 'scope', 'label' => '封禁范围', 'status' => 'ok',
                  'detail' => '仅网站端口（nginx deny.conf 覆盖的端口）'];
    }

    // 7) 应有的封禁 vs 实际下发
    $drift = xzs_deny_drift();    if ($drift['want'] > 0 && $drift['missing']) {
        $out[] = ['key' => 'drift', 'label' => '封禁一致性', 'status' => 'warn',
                  'detail' => sprintf('%d 条未下发：%s', count($drift['missing']),
                                      implode('、', array_slice($drift['missing'], 0, 5)))];
    } else {
        $out[] = ['key' => 'drift', 'label' => '封禁一致性', 'status' => 'ok',
                  'detail' => sprintf('应有 %d 条，已下发 %d 条', $drift['want'], $drift['have'])];
    }

    return $out;
}
