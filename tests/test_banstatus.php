<?php
/**
 * 封禁状态列（xzs_ban_status）的验证。
 *
 * 这张表要回答"这个 IP 封了没有"，而封禁在架构里分三处：
 * nginx(deny.conf) / fail2ban(iptables) / 名单但没下发。
 * 三种情况必须给出不同结果，否则管理员会重复封禁或误以为已封。
 *
 * 用法：php tests/test_banstatus.php <phase>
 */

define('ABSPATH', dirname(__DIR__));

if (!function_exists('wp_json_encode')) {
    function wp_json_encode($d, $f = 0) { return json_encode($d, $f); }
}
if (!function_exists('current_time')) {
    function current_time($t) { return date('Y-m-d H:i:s'); }
}
if (!function_exists('esc_html')) {
    function esc_html($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }
}

$base = __DIR__ . '/.test-banstatus';
if (!defined('XZ_SENTINEL_BASE')) {
    define('XZ_SENTINEL_BASE', $base);
}

require dirname(__DIR__) . '/includes/data.php';

$fail = 0;
function ok($c, $label, $got = '') {
    global $fail;
    if ($c) {
        echo "  PASS  $label\n";
    } else {
        echo "  FAIL  $label   got=" . var_export($got, true) . "\n";
        $fail++;
    }
}

$phase = $argv[1] ?? '';

if ($phase === 'mixed') {
    echo "=== 封禁状态：四种情况 ===\n";

    // 1. nginx 已下发
    $s = xzs_ban_status('203.0.113.5');
    ok($s['state'] === 'blocked', 'deny.conf 里的 IP -> 已封禁', $s);
    ok(strpos($s['label'], 'nginx') !== false, '标注来源 nginx', $s['label']);
    ok($s['cls'] === 'ok', '样式类 ok', $s['cls']);

    // 2. 被更宽网段覆盖
    $s = xzs_ban_status('10.9.9.9');
    ok($s['state'] === 'blocked', '被 /8 覆盖的 IP 也算已封禁', $s);

    // 3. fail2ban 封的
    $s = xzs_ban_status('198.51.100.77');
    ok($s['state'] === 'blocked', 'fail2ban jail 里的 IP -> 已封禁', $s);
    ok(strpos($s['label'], 'fail2ban') !== false, '标注来源 fail2ban', $s['label']);

    // 4. 两个都封了
    $s = xzs_ban_status('9.9.9.9');
    ok($s['state'] === 'blocked', '两层都封 -> 已封禁', $s);
    ok(strpos($s['label'], 'nginx') !== false && strpos($s['label'], 'fail2ban') !== false,
       '两层来源都标出来', $s['label']);

    // 5. 写进 admin.json 但还没下发
    $s = xzs_ban_status('192.0.2.10');
    ok($s['state'] === 'pending', 'admin.json 有但 deny.conf 没有 -> 待下发', $s);
    ok($s['cls'] === 'warn', '待下发用 warn 样式', $s['cls']);

    // 6. 手工名单里写了但还没下发（原来的 pending.json 那一路已取消）
    $s = xzs_ban_status('192.0.2.77');
    ok($s['state'] === 'pending', 'manual.txt 里 -> 待下发', $s);

    // 7. 完全没封
    $s = xzs_ban_status('1.1.1.1');
    ok($s['state'] === 'none', '不在任何名单 -> 未封禁', $s);
    ok($s['label'] === '未封禁', '文案是未封禁', $s['label']);

    // 8. IPv6
    $s = xzs_ban_status('2001:db8::1');
    ok($s['state'] === 'blocked', 'IPv6 已封禁也能认出来', $s);

    // 9. 空值不应崩
    $s = xzs_ban_status('');
    ok($s['state'] === 'none', '空字符串不炸', $s);

    // 10. 非法输入不炸
    $s = xzs_ban_status('not-an-ip');
    ok($s['state'] === 'none', '非法输入不炸', $s);
}

exit($fail === 0 ? 0 : 1);
