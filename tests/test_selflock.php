<?php
/**
 * 自锁保护的验证：xzs_self_ips() / xzs_self_lock_reason() / xzs_client_ip()
 *
 * 背景：后台封禁没有白名单，管理员在外面用手机登录时若触发了规则，
 * 可能把自己封在门外——这次真发生了（探测流量被封，后续全部 403）。
 * 目标不是禁止封自己（那是合法操作），而是在做之前明确提示一次。
 *
 * 用法：php tests/test_selflock.php <phase>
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

$base = __DIR__ . '/.test-selflock';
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

switch ($phase) {

case 'clientip':
    echo "=== 取客户端 IP ===\n";
    $_SERVER = ['REMOTE_ADDR' => '203.0.113.9'];
    ok(xzs_client_ip() === '203.0.113.9', '只有 REMOTE_ADDR 时取它', xzs_client_ip());

    $_SERVER = ['HTTP_X_FORWARDED_FOR' => '198.51.100.7, 10.0.0.1, 10.0.0.2',
                'REMOTE_ADDR' => '10.0.0.1'];
    ok(xzs_client_ip() === '198.51.100.7', 'XFF 只取第一个', xzs_client_ip());

    $_SERVER = ['HTTP_CF_CONNECTING_IP' => '192.0.2.5',
                'HTTP_X_FORWARDED_FOR' => '1.1.1.1',
                'REMOTE_ADDR' => '10.0.0.1'];
    ok(xzs_client_ip() === '192.0.2.5', 'CF 头优先', xzs_client_ip());

    $_SERVER = ['HTTP_X_FORWARDED_FOR' => 'not-an-ip', 'REMOTE_ADDR' => '203.0.113.9'];
    ok(xzs_client_ip() === '203.0.113.9', '非法 XFF 回落到 REMOTE_ADDR', xzs_client_ip());

    $_SERVER = ['HTTP_X_FORWARDED_FOR' => '2001:db8::5', 'REMOTE_ADDR' => '10.0.0.1'];
    ok(xzs_client_ip() === '2001:db8::5', 'IPv6 也认', xzs_client_ip());

    $_SERVER = [];
    ok(xzs_client_ip() === '', '什么都没有时返回空串', xzs_client_ip());
    break;

case 'selfips':
    echo "=== 自身 IP 白名单（self.txt）===\n";
    $list = xzs_self_ips();
    ok(in_array('203.0.113.9/32', $list, true), 'self.txt 里的单 IP 被规范化收录', $list);
    ok(in_array('198.51.100.0/24', $list, true), 'self.txt 里的 CIDR 收录', $list);
    ok(in_array('2001:db8::5/128', $list, true), 'IPv6 收录', $list);
    ok(!in_array('1.2.3.4/32', $list, true), '注释掉的不收录', $list);
    break;

case 'danger':
    echo "=== 自锁判定 ===\n";
    $_SERVER = ['REMOTE_ADDR' => '203.0.113.9'];

    // 封自己的当前 IP
    $r = xzs_self_lock_reason('203.0.113.9');
    ok($r !== null, '封当前访问者 IP -> 有警告', $r);
    ok(strpos($r, '203.0.113.9') !== false, '警告里点明是哪个 IP', $r);

    // 封一个包含自己 IP 的网段
    $r = xzs_self_lock_reason('203.0.113.0/24');
    ok($r !== null, '封包含自己的网段 -> 有警告', $r);

    // 封白名单里的其他 IP
    $r = xzs_self_lock_reason('198.51.100.55');
    ok($r !== null, '封白名单网段内的 IP -> 有警告', $r);

    // 封无关 IP
    $r = xzs_self_lock_reason('8.8.8.8');
    ok($r === null, '封无关 IP -> 无警告', $r);

    // 封无关网段
    $r = xzs_self_lock_reason('203.0.114.0/24');
    ok($r === null, '封无关网段 -> 无警告', $r);

    // 非法输入
    ok(xzs_self_lock_reason('not-an-ip') === null, '非法输入不报警也不崩');
    ok(xzs_self_lock_reason('') === null, '空串不报警');

    echo "\n=== 换个访问者 IP，判定要跟着变 ===\n";
    $_SERVER = ['REMOTE_ADDR' => '8.8.8.8'];
    $r = xzs_self_lock_reason('203.0.113.9');
    ok($r !== null, '自己不在该 IP 上，但它在白名单里 -> 仍警告', $r);
    $r = xzs_self_lock_reason('8.8.8.8');
    ok($r !== null, '封当前访问者（不在白名单）-> 警告', $r);
    break;

default:
    fwrite(STDERR, "未知 phase: $phase\n");
    exit(2);
}

exit($fail === 0 ? 0 : 1);
