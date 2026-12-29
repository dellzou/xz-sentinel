<?php
/**
 * 组件健康 / 差异检测 / 生效判定 / XSS 转义 的验证。
 *
 * 本机 PHP 进程无法写文件，所以夹具（stats.json、state/*.json 等）由
 * _run_health.ps1 预先写入，这里只负责读和断言 —— 这也更贴近真实运行：
 * 插件本来就是只读方。
 *
 * 用法：php _test_health.php <phase>
 */

define('ABSPATH', __DIR__);

if (!function_exists('wp_json_encode')) {
    function wp_json_encode($d, $f = 0) { return json_encode($d, $f); }
}
if (!function_exists('current_time')) {
    function current_time($t) { return date('Y-m-d H:i:s'); }
}
if (!function_exists('esc_html')) {
    function esc_html($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }
}
if (!function_exists('esc_attr')) {
    function esc_attr($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }
}

$base = __DIR__ . '/.test-health';
if (!defined('XZ_SENTINEL_BASE')) {
    define('XZ_SENTINEL_BASE', $base);
}

require dirname(__DIR__) . '/includes/data.php';

$phase = $argv[1] ?? '';

$fail = 0;
function ok($cond, $label, $got = '') {
    global $fail;
    if ($cond) {
        echo "  PASS  $label\n";
    } else {
        echo "  FAIL  $label   got=" . var_export($got, true) . "\n";
        $fail++;
    }
}

function comps() {
    $by = [];
    foreach (xzs_components() as $c) {
        $by[$c['key']] = $c;
    }
    return $by;
}

switch ($phase) {

/* ---------------------------------------------------------------- 全新安装 */
case 'fresh':
    echo "=== 全新安装：目录在，但什么都没跑 ===\n";
    $by = comps();
    ok($by['collect']['status'] === 'err', '采集：stats.json 缺失 → err', $by['collect']['detail']);
    ok($by['export']['status'] === 'err', '下发：从未运行 → err', $by['export']['detail']);
    ok($by['nginx']['status'] === 'warn', 'nginx：未检测 → warn', $by['nginx']['detail']);
    ok($by['f2b']['status'] === 'warn', 'fail2ban：status.json 缺失 → warn', $by['f2b']['detail']);
    ok(isset($by['drift']), '存在封禁一致性行');
    break;

/* ------------------------------------------------------------------ 全绿 */
case 'healthy':
    echo "=== 一切正常 ===\n";
    $by = comps();
    ok($by['collect']['status'] === 'ok', '采集 ok', $by['collect']['detail']);
    ok($by['f2b']['status'] === 'ok', 'fail2ban ok', $by['f2b']['detail']);
    ok($by['export']['status'] === 'ok', '下发 ok', $by['export']['detail']);
    ok($by['nginx']['status'] === 'ok', 'nginx 接入 ok', $by['nginx']['detail']);
    ok($by['drift']['status'] === 'ok', '封禁一致 ok', $by['drift']['detail']);
    break;

/* --------------------------------------------------------- 没接入 nginx */
case 'noinclude':
    echo "=== 关键：deny.conf 没被 include ===";
    echo "（旧版无法发现，会一直显示已生效）\n";
    $by = comps();
    ok($by['nginx']['status'] === 'err', '未接入 → err', $by['nginx']['detail']);
    ok(stripos($by['nginx']['detail'], '不会生效') !== false,
       '文案明确说明封禁不会生效', $by['nginx']['detail']);
    break;

/* ------------------------------------------------------------- 下发失败 */
case 'exportfail':
    echo "=== 关键：下发失败要带原因 ===\n";
    $by = comps();
    ok($by['export']['status'] === 'err', '下发失败 → err', $by['export']['detail']);
    ok(stripos($by['export']['detail'], 'nginx -t') !== false,
       'detail 里带具体原因', $by['export']['detail']);
    break;

/* --------------------------------------------------------- 下发过久未跑 */
case 'exportstale':
    echo "=== 关键：下发一小时没跑 ===\n";
    $by = comps();
    ok($by['export']['status'] === 'err', '过久未跑 → err', $by['export']['detail']);
    break;

/* --------------------------------------------------------- 采集过久未跑 */
case 'collectstale':
    echo "=== 采集过久未更新 ===\n";
    $by = comps();
    ok($by['collect']['status'] === 'err', 'stats.json 很旧 → err', $by['collect']['detail']);
    break;

/* ------------------------------------------------------- 封禁应下未下 */
case 'drift':
    echo "=== 封禁一致性：应有但未下发 ===\n";
    $d = xzs_deny_drift();
    ok($d['want'] === 2, '应有 2 条', $d['want']);
    ok(in_array('198.51.100.9/32', $d['missing'], true),
       '198.51.100.9/32 被报为未下发', $d['missing']);
    $by = comps();
    ok($by['drift']['status'] === 'warn', '一致性行给 warn', $by['drift']['detail']);
    ok(strpos($by['drift']['detail'], '198.51.100.9') !== false,
       'detail 里点名未下发的 IP', $by['drift']['detail']);
    break;

/* ------------------------------------------- IPv6 / CIDR 的生效标记 */
case 'activeflags':    echo "=== 生效标记：IPv6 与非规范 CIDR ===\n";
    echo "（旧版这两类永远显示“等待下发”）\n";
    $rows = xzs_ban_rows();
    $st = [];
    foreach ($rows as $r) {
        $st[$r['ip']] = $r['active'];
    }
    ok(isset($st['2001:db8::1']) && $st['2001:db8::1'] === true,
       'IPv6 单地址标记已生效', $st);
    ok(isset($st['1.2.3.4/24']) && $st['1.2.3.4/24'] === true,
       'CIDR 标记已生效（能对上规范化后的 1.2.3.0/24）', $st);
    ok(isset($st['9.9.9.9']) && $st['9.9.9.9'] === false,
       '确实未下发的仍是等待下发', $st);
    ok(isset($st['10.9.9.9']) && $st['10.9.9.9'] === true,
       '被更宽网段覆盖的也认作已生效', $st);

    // deny.conf 里没有来源的条目要能认出来（v0.6.0：不再叫"自动封禁"，
    // 因为本机已经不做自动封禁了，剩下的只可能是手工改过文件或历史遗留）
    $srcs = [];
    foreach ($rows as $r) {
        $srcs[$r['ip']] = $r['source'];
    }
    ok(($srcs['172.16.5.5'] ?? '') === 'auto', 'deny.conf 独有条目标为来源未知', $srcs);
    break;

/* ------------------------------------------------- nginx 只接了 server 级 */
case 'serveronly':
    echo "=== nginx 只接在某个 server 块里 ===\n";
    echo "（8090/8444 那些独立端口根本没被保护，必须报 warn 而不是 ok）\n";
    $by = comps();
    ok($by['nginx']['status'] === 'warn', 'server 级 → warn', $by['nginx']['detail']);
    ok(strpos($by['nginx']['detail'], '8090') !== false,
       'detail 点名未覆盖的端口', $by['nginx']['detail']);
    ok(strpos($by['nginx']['detail'], 'http 级') !== false,
       'detail 给出改到 http 级的办法', $by['nginx']['detail']);
    break;

/* ------------------------------------------------------ 腾讯云告警同步 */
case 'cloud':
    echo "=== 腾讯云告警：检测在云上，落地在本机 ===\n";
    $ck = xzs_cloud();
    ok($ck['count'] === 3, '读到 3 个来源 IP', $ck['count']);
    ok($ck['total'] === 376, '攻击次数合计 359+12+5', $ck['total']);

    // 只有 198.51.100.99 在 deny.conf 里
    $gap = xzs_cloud_gap();
    ok($gap['landed'] === 1, '只有 1 个已落地', $gap['landed']);
    ok(count($gap['missing']) === 2, '2 个未落地', $gap['missing']);
    ok(in_array('203.0.113.77', $gap['missing'], true),
       '203.0.113.77 被认出未落地', $gap['missing']);

    $by = comps();
    ok($by['cloud']['status'] === 'warn', '有未落地 → warn', $by['cloud']['detail']);
    ok(strpos($by['cloud']['detail'], '没落地') !== false,
       'detail 说明有几个没落地', $by['cloud']['detail']);

    // 腾讯云的 IP 也要算进"应有"，否则一致性永远差一截
    $d = xzs_deny_drift();
    ok($d['want'] >= 3, '腾讯云 IP 计入应有条数', $d['want']);
    break;

/* ------------------------------------------------ 腾讯云文件缺失/过期 */
case 'cloudmissing':
    echo "=== 没有 cloud.json 时不能崩，还要给出怎么补 ===\n";
    $ck = xzs_cloud();
    ok($ck['count'] === 0, '没有数据时返回 0 条', $ck['count']);
    $by = comps();
    ok($by['cloud']['status'] === 'warn', '缺失 → warn', $by['cloud']['detail']);
    ok(strpos($by['cloud']['detail'], 'cloud-inbox') !== false,
       'detail 给出收件目录', $by['cloud']['detail']);
    break;

case 'cloudstale':
    echo "=== cloud.json 一天没更新 ===\n";
    $by = comps();
    ok($by['cloud']['status'] === 'warn', '过期 → warn', $by['cloud']['detail']);
    ok(strpos($by['cloud']['detail'], '小时未更新') !== false,
       'detail 说清多久没更新', $by['cloud']['detail']);
    break;

/* -------------------------------------------------------------- XSS */
case 'xss':
    echo "=== XSS：日志里的 UA 必须被安全转义 ===\n";
    $payload = ['today' => ['ips' => [[
        'ip' => '1.2.3.4',
        'ua' => '</script><img src=x onerror=alert(1)>',
    ]]]];
    $old = wp_json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $new = wp_json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    ok(strpos($old, '</script>') !== false, '旧写法确实带出裸 </script>（复现漏洞）');
    ok(strpos($new, '</script>') === false, '新写法不含裸 </script>', $new);
    ok(stripos($new, '\u003C') !== false, '尖括号转义为 \\u003C', $new);
    ok(json_decode($new, true)['today']['ips'][0]['ua'] === '</script><img src=x onerror=alert(1)>',
       '转义后解码仍是原文（不破坏数据）');
    break;

default:
    fwrite(STDERR, "未知 phase: $phase\n");
    exit(2);
}

exit($fail === 0 ? 0 : 1);
