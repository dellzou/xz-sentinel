<?php
/**
 * data.php 里纯函数的验证脚本（不依赖 WordPress）。
 * 用法：php _test_data.php
 */

define('ABSPATH', __DIR__);

// 打桩 wp_json_encode 等 WordPress 函数
if (!function_exists('wp_json_encode')) {
    function wp_json_encode($d, $f = 0) { return json_encode($d, $f); }
}
if (!function_exists('current_time')) {
    function current_time($t) { return date('Y-m-d H:i:s'); }
}

require dirname(__DIR__) . '/includes/data.php';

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

echo "=== xzs_norm_cidr：必须与 python ipaddress 同口径 ===\n";
$cases = [
    '1.2.3.4'            => '1.2.3.4/32',
    '1.2.3.4/24'         => '1.2.3.0/24',
    '1.2.3.4/32'         => '1.2.3.4/32',
    '2001:db8::1'        => '2001:db8::1/128',
    '2001:DB8:0:0::1/64' => '2001:db8::/64',
    '::1'                => '::1/128',
    '10.0.0.0/8'         => '10.0.0.0/8',
    ' 1.2.3.4 '          => '1.2.3.4/32',
];
foreach ($cases as $in => $want) {
    $got = xzs_norm_cidr($in);
    ok($got === $want, "norm($in) = $want", $got);
}
foreach (['bad', '1.2.3.4/33', '1.2.3.4/', '', '1.2.3.4/-1'] as $bad) {
    ok(xzs_norm_cidr($bad) === null, "norm($bad) = null", xzs_norm_cidr($bad));
}

echo "\n=== xzs_valid_ip：与 export.sh 的 /8 与 /32 下限一致 ===\n";
$valid = ['1.2.3.4', '1.2.3.0/24', '10.0.0.0/8', '2001:db8::/32', '::1'];
foreach ($valid as $v) {
    ok(xzs_valid_ip($v) === true, "valid($v) = true");
}
$invalid = ['0.0.0.0/0', '10.0.0.0/7', '2001:db8::/31', 'bad', '1.2.3.4/33'];
foreach ($invalid as $v) {
    ok(xzs_valid_ip($v) === false, "valid($v) = false");
}

echo "\n=== xzs_ip_covered：生效判定的核心 ===\n";
$active = ['1.2.3.0/24' => true, '2001:db8::1/128' => true, '9.9.9.9/32' => true];
ok(xzs_ip_covered('1.2.3.4', $active) === true, '1.2.3.4 被 1.2.3.0/24 覆盖');
ok(xzs_ip_covered('1.2.3.4/32', $active) === true, '1.2.3.4/32 被 1.2.3.0/24 覆盖');
ok(xzs_ip_covered('1.2.4.4', $active) === false, '1.2.4.4 不被覆盖');
ok(xzs_ip_covered('2001:db8::1', $active) === true, 'IPv6 精确匹配');
ok(xzs_ip_covered('2001:db8::2', $active) === false, 'IPv6 不误判');
ok(xzs_ip_covered('9.9.9.9', $active) === true, '9.9.9.9 精确匹配');

echo "\n=== 回归：旧版把 2001:db8::1 判成永不生效的问题 ===\n";
// 旧逻辑：in_array('2001:db8::1', ['2001:db8::1/128']) || isset(['2001:db8::1/32'])
// 新逻辑必须返回 true
ok(xzs_ip_covered('2001:db8::1', ['2001:db8::1/128' => true]) === true,
   'IPv6 单地址现在判定为已生效（旧版恒为 false）');

echo "\n=== 回归：1.2.3.4/24 规范化后能对上 ===\n";
ok(xzs_ip_covered('1.2.3.4/24', ['1.2.3.0/24' => true]) === true,
   '非规范输入也能匹配（旧版恒为 false）');

echo "\n";
echo $fail === 0 ? "全部通过\n" : "有 $fail 项失败\n";
exit($fail === 0 ? 0 : 1);
