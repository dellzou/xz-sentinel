<?php
/**
 * 页面渲染冒烟测试：真跑 xzs_render_page() / xzs_render_widget()，
 * 看输出的 HTML 是否合理、有没有报错、XSS 是否被转义。
 *
 * 需要在 WordPress 之外打桩，所以只验证"结构"与"安全"，不验证样式。
 * 用法：php tests/test_render.php
 */

define('ABSPATH', dirname(__DIR__));

// ---- WordPress 桩 ----
$GLOBALS['__actions'] = [];
function add_action($h, $c, $p = 10, $a = 1) { $GLOBALS['__actions'][$h][] = $c; }
function add_menu_page(...$a) {}
function plugin_dir_path($f) { return dirname($f) . '/'; }
function plugin_dir_url($f) { return 'http://example.test/wp-content/plugins/xz-sentinel/'; }
function register_activation_hook(...$a) {}
function wp_enqueue_style(...$a) {}
function wp_enqueue_script(...$a) {}
function wp_add_dashboard_widget(...$a) {}
function admin_url($p = '') { return 'http://example.test/wp-admin/' . $p; }
function esc_html($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }
function esc_attr($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }
function esc_url($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }
function wp_json_encode($d, $f = 0) { return json_encode($d, $f); }
function wp_create_nonce($a) { return 'testnonce'; }
function current_user_can($c) { return true; }
function wp_die($m) { throw new RuntimeException('wp_die: ' . $m); }
function wp_send_json_error(...$a) {}
function wp_send_json_success(...$a) {}
function check_ajax_referer(...$a) {}
function sanitize_text_field($s) { return trim((string) $s); }
function wp_unslash($s) { return $s; }
function current_time($t) { return date('Y-m-d H:i:s'); }
function human_time_diff($a, $b = 0) { return '5 分钟'; }
function get_transient($k) { return false; }
function set_transient(...$a) {}
function delete_transient(...$a) {}

require dirname(__DIR__) . '/includes/data.php';

$base = __DIR__ . '/.test-render';
if (!is_dir($base . '/state')) {
    fwrite(STDERR, "缺少 $base/state\n");
    exit(1);
}
if (!defined('XZ_SENTINEL_BASE')) {
    define('XZ_SENTINEL_BASE', $base);
}

// 模拟插件主文件里的函数（不 require 整个文件，避免重复定义注册钩子）
define('XZS_VERSION', '0.2.0');
define('XZS_DIR', dirname(__DIR__) . '/');
define('XZS_URL', 'http://example.test/wp-content/plugins/xz-sentinel/');

$fail = 0;
function ok($c, $label, $got = '') {
    global $fail;
    if ($c) {
        echo "  PASS  $label\n";
    } else {
        echo "  FAIL  $label   got=" . substr(var_export($got, true), 0, 300) . "\n";
        $fail++;
    }
}

// 从主文件里抽出渲染函数并执行
$src = file_get_contents(dirname(__DIR__) . '/xz-sentinel.php');
// 去掉会注册钩子的顶层调用，只保留函数定义
$src = preg_replace('/^add_action\(.*?\);\s*$/m', '', $src);
$src = preg_replace('/^register_activation_hook\(.*?\);\s*$/m', '', $src);
// 去掉对 data.php 的 require（已加载）
$src = str_replace("require_once XZS_DIR . 'includes/data.php';", '', $src);
// 去掉主文件里的 define（已定义）
$src = preg_replace('/^define\(\'XZS_(VERSION|DIR|URL)\'.*?\);\s*$/m', '', $src);

$code = preg_replace('/^\s*<\?php/', '', $src);
// 本机 PHP 无法写文件，用 eval 装载函数定义
$code = rtrim($code);
eval($code);

echo "=== 完整看板渲染 ===\n";
ob_start();
try {
    xzs_render_page();
    $html = ob_get_clean();
    ok(true, '渲染未抛异常');
} catch (Throwable $e) {
    $html = ob_get_clean();
    ok(false, '渲染未抛异常', $e->getMessage());
    $html = '';
}

if ($html !== '') {
    ok(strlen($html) > 1000, '产出了像样的 HTML', strlen($html));
    ok(strpos($html, '站点防护') !== false, '有标题');
    ok(strpos($html, '安全组件状态') !== false, '有组件健康面板');
    ok(strpos($html, '疑似扫描') !== false, '有疑似扫描表');
    ok(strpos($html, '响应状态码') !== false, '有状态码面板');
    ok(strpos($html, 'xzs-comp-row') !== false, '组件行有渲染出来');
    ok(strpos($html, '腾讯云检测到的攻击') !== false, '有腾讯云告警面板');
    ok(strpos($html, '腾讯云告警') !== false, '组件健康里有腾讯云同步行');
    ok(strpos($html, '203.0.113.77') !== false, '腾讯云来源 IP 有列出');
    ok(strpos($html, 'Laravel framework') !== false, '漏洞名有显示');
    // 192.0.2.77 不在 deny.conf 里 → 必须报"未落地"
    ok(strpos($html, '个来源 IP 腾讯云报过') !== false, '未落地 IP 有提示');
    ok(strpos($html, 'data-reason="cloud"') !== false, '未落地的给了封禁按钮');
    ok(strpos($html, 'id="xzs-ban-pager"') !== false, '黑名单有分页容器');
    ok(strpos($html, 'id="xzs-cloud-tbody"') !== false, '腾讯云表格 tbody 有分页 id');
    ok(strpos($html, 'id="xzs-cloud-pager"') !== false, '腾讯云表格有分页容器');
    ok(substr_count($html, '<div class="xzs-panel"') >= 7, '面板数量合理',
       substr_count($html, '<div class="xzs-panel"'));
    ok(strpos($html, 'window.XZS_DATA') !== false, '注入了前端数据');
    ok(strpos($html, '</script><') === false, '没有裸 </script> 注入');
    ok(strpos($html, '<img src=x') === false, '攻击者 UA 未原样落进页面');

    // 关键：payload 必须能解析回来
    if (preg_match('/window\.XZS_DATA = (.*?);<\/script>/s', $html, $m)) {
        $json = $m[1];
        $data = json_decode($json, true);
        ok(is_array($data), 'payload 是合法 JSON');
        ok(isset($data['nonce']) && $data['nonce'] === 'testnonce', 'nonce 已带出');
        $ua = $data['today']['ips'][0]['ua'] ?? '';
        ok($ua === '</script><img src=x onerror=alert(1)>',
           '转义后解码仍是原始 UA（数据没坏）', $ua);
    } else {
        ok(false, '能匹配到 payload');
    }
}

echo "\n=== 仪表盘小工具渲染 ===\n";
ob_start();
try {
    xzs_render_widget();
    $w = ob_get_clean();
    ok(true, '小工具渲染未抛异常');
} catch (Throwable $e) {
    $w = ob_get_clean();
    ok(false, '小工具渲染未抛异常', $e->getMessage());
    $w = '';
}
if ($w !== '') {
    ok(strpos($w, 'xzs-kpis') !== false, '有 KPI 区');
    ok(strpos($w, '组件状态') !== false, '小工具里也有组件状态');
    ok(strpos($w, '查看完整看板') !== false, '有跳转链接');
}

echo "\n" . ($fail === 0 ? "全部通过\n" : "有 $fail 项失败\n");
exit($fail === 0 ? 0 : 1);
