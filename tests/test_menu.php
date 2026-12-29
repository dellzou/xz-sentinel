<?php
/**
 * 后台菜单注册的验证。
 *
 * 重点：页面挂在「仪表盘」下（父 slug 必须是 index.php），显示名是「站点防护」，
 * 且 URL 用 index.php?page=… 而不是 admin.php?page=…（后者会 404）。
 *
 * 用法：php tests/test_menu.php
 */

define('ABSPATH', dirname(__DIR__));

$GLOBALS['__menus'] = [];
$GLOBALS['__styles'] = [];

// ---- WordPress 桩 ----
function add_action($h, $c, $p = 10, $a = 1) { $GLOBALS['__actions'][$h][] = $c; }
function add_menu_page(...$a) { $GLOBALS['__menus'][] = ['type' => 'top', 'args' => $a]; }
function add_submenu_page(...$a) { $GLOBALS['__menus'][] = ['type' => 'sub', 'args' => $a]; }
function wp_add_dashboard_widget(...$a) { $GLOBALS['__widgets'][] = $a; }
function plugin_dir_path($f) { return dirname($f) . '/'; }
function plugin_dir_url($f) { return 'http://example.test/wp-content/plugins/xz-sentinel/'; }
function register_activation_hook(...$a) {}
function wp_enqueue_style($h, ...$a) { $GLOBALS['__styles'][$h] = $a; }
function wp_enqueue_script(...$a) {}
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

define('XZS_VERSION', '0.2.0');
define('XZS_DIR', dirname(__DIR__) . '/');
define('XZS_URL', 'http://example.test/wp-content/plugins/xz-sentinel/');

require dirname(__DIR__) . '/includes/data.php';

$base = __DIR__ . '/.test-menu';
if (!is_dir($base . '/state')) {
    fwrite(STDERR, "缺少 $base/state\n");
    exit(1);
}
if (!defined('XZ_SENTINEL_BASE')) {
    define('XZ_SENTINEL_BASE', $base);
}

// 装载插件函数定义（去掉顶层注册调用）
$src = file_get_contents(dirname(__DIR__) . '/xz-sentinel.php');
$src = preg_replace('/^add_action\(.*?\);\s*$/m', '', $src);
$src = preg_replace('/^register_activation_hook\(.*?\);\s*$/m', '', $src);
$src = str_replace("require_once XZS_DIR . 'includes/data.php';", '', $src);
$src = preg_replace('/^define\(\'XZS_(VERSION|DIR|URL)\'.*?\);\s*$/m', '', $src);
eval(preg_replace('/^\s*<\?php/', '', rtrim($src)));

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

echo "=== 菜单注册 ===\n";
xzs_register_menu();

$menus = $GLOBALS['__menus'];
ok(count($menus) === 1, '只注册了一个菜单项', count($menus));

$m = $menus[0] ?? ['type' => '', 'args' => []];
ok($m['type'] === 'sub', '用的是子菜单（add_submenu_page），不再占侧栏顶级位', $m['type']);

// add_submenu_page($parent_slug, $page_title, $menu_title, $capability, $menu_slug, $callback)
$args = $m['args'];
ok(($args[0] ?? '') === 'index.php', '父级是 index.php（即「仪表盘」）', $args[0] ?? '');
ok(($args[1] ?? '') === '站点防护', '页面标题是「站点防护」', $args[1] ?? '');
ok(($args[2] ?? '') === '站点防护', '侧栏显示名是「站点防护」', $args[2] ?? '');
ok(($args[3] ?? '') === 'manage_options', '权限是 manage_options', $args[3] ?? '');
ok(($args[4] ?? '') === 'xz-sentinel', 'slug 仍为 xz-sentinel（数据目录/服务名都按它）', $args[4] ?? '');
ok(($args[5] ?? '') === 'xzs_render_page', '回调是 xzs_render_page', $args[5] ?? '');

echo "\n=== 仪表盘小工具 ===\n";
xzs_register_widget();
$w = $GLOBALS['__widgets'][0] ?? [];
ok(($w[0] ?? '') === 'xzs_dashboard_widget', '小工具 id 未变', $w[0] ?? '');
ok(($w[1] ?? '') === '站点防护 · 今日', '小工具标题已改名', $w[1] ?? '');

echo "\n=== 资源加载条件 ===\n";
$GLOBALS['__styles'] = [];
// 仪表盘首页
xzs_admin_assets('index.php');
ok(isset($GLOBALS['__styles']['xzs-admin']), '仪表盘首页加载样式');

// 子菜单页：挂在 index.php 下的 hook 形如 dashboard_page_xz-sentinel
$GLOBALS['__styles'] = [];
xzs_admin_assets('dashboard_page_xz-sentinel');
ok(isset($GLOBALS['__styles']['xzs-admin']), '子菜单页加载样式（hook 含 xz-sentinel）');

// 无关页面不应加载
$GLOBALS['__styles'] = [];
xzs_admin_assets('edit.php');
ok(!isset($GLOBALS['__styles']['xzs-admin']), '无关页面不加载样式');

echo "\n=== 跳转链接 ===\n";
ob_start();
xzs_render_widget();
$html = ob_get_clean();
ok(strpos($html, 'index.php?page=xz-sentinel') !== false,
   '小工具链接用 index.php?page=…', $html);
ok(strpos($html, 'admin.php?page=xz-sentinel') === false,
   '不再有会 404 的 admin.php 链接');

echo "\n" . ($fail === 0 ? "全部通过\n" : "有 $fail 项失败\n");
exit($fail === 0 ? 0 : 1);
