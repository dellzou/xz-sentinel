<?php
/**
 * Plugin Name: 站点防护
 * Plugin URI:  https://github.com/dellzou/xz-sentinel
 * Description: 入侵防护闭环看板：安全组件健康状态、今日攻击统计与趋势、封禁下发与生效确认，支持网页导入腾讯云攻击导出文件/链接并全端口自动封禁、黑名单按来源筛选与解封。
 * Version:     0.7.1
 * Author:      ZouNing
 * Author URI:  https://xiaozou123.cn
 * License:     MIT
 * Text Domain: xz-sentinel
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) {
    exit;
}

define('XZS_VERSION', '0.7.1');
define('XZS_DIR', plugin_dir_path(__FILE__));
define('XZS_URL', plugin_dir_url(__FILE__));

require_once XZS_DIR . 'includes/data.php';
require_once XZS_DIR . 'includes/cloud-import.php';

/**
 * 只在看板页与仪表盘加载资源，别污染整个后台。
 */
function xzs_admin_assets(string $hook): void
{
    $is_dash = $hook === 'index.php';
    $is_page = strpos($hook, 'xz-sentinel') !== false;
    if (!$is_dash && !$is_page) {
        return;
    }
    wp_enqueue_style('xzs-admin', XZS_URL . 'assets/admin.css', [], XZS_VERSION);
}

add_action('admin_enqueue_scripts', 'xzs_admin_assets');

/* ------------------------------------------------------------------ 仪表盘小工具 */

function xzs_register_widget(): void
{
    wp_add_dashboard_widget('xzs_dashboard_widget', '站点防护 · 今日', 'xzs_render_widget');
}

add_action('wp_dashboard_setup', 'xzs_register_widget');

/**
 * 环境问题提示。返回 null 表示一切正常。
 *
 * 按"能不能修、往哪儿修"排序：先报 open_basedir（配置问题），
 * 再报文件缺失（没装定时任务），最后报过期（任务挂了）。
 * 组件健康有硬错误时以组件为准——那里面连 nginx 接入、下发失败都能报。
 */
function xzs_notice(): ?array
{
    $d = xzs_diag();

    if ($d['blocked']) {
        return ['level' => 'error', 'msg' => sprintf(
            'PHP 的 open_basedir 读不到数据目录 %s。当前值：%s。'
            . '请在站点根 .user.ini 的 open_basedir 末尾追加 :%s/，再重载 PHP-FPM。',
            $d['base'],
            $d['open_basedir'] !== '' ? $d['open_basedir'] : '(空)',
            rtrim($d['base'], '/')
        )];
    }
    if (!$d['dir_exists']) {
        return ['level' => 'error', 'msg' => sprintf(
            '数据目录 %s 不存在。请在服务器上运行插件目录下的 bin/install.sh。',
            $d['base']
        )];
    }
    if (!$d['stats_exists']) {
        return ['level' => 'error', 'msg' => '统计文件 stats.json 不存在。检查 systemctl status xz-sentinel-collect.timer'];
    }
    if (!$d['admin_writable']) {
        return ['level' => 'warning', 'msg' => 'admin.json 不可写，后台录入黑名单会失败。检查属主是否为 www。'];
    }

    // 关键的两条：接入与下发。写不出"已生效"就别让管理员以为封上了。
    foreach (xzs_components() as $c) {
        if ($c['status'] === 'err' && in_array($c['key'], ['nginx', 'export'], true)) {
            return ['level' => 'error', 'msg' => $c['label'] . '：' . $c['detail']];
        }
    }

    if ($d['stats_age'] > 1800) {
        return ['level' => 'warning', 'msg' => sprintf(
            '统计数据已 %d 分钟未更新，检查 systemctl status xz-sentinel-collect.timer。',
            (int) floor($d['stats_age'] / 60)
        )];
    }
    return null;
}

/**
 * 组件健康红绿灯。
 */
function xzs_render_components(): void
{
    $rows = xzs_components();
    $icon = ['ok' => '●', 'warn' => '●', 'err' => '●'];
    echo '<div class="xzs-panel"><h2>安全组件状态</h2><div class="xzs-comp">';
    foreach ($rows as $r) {
        printf(
            '<div class="xzs-comp-row xzs-comp-%s"><span class="xzs-dot">%s</span>'
            . '<span class="xzs-comp-name">%s</span><span class="xzs-comp-detail">%s</span></div>',
            esc_attr($r['status']),
            esc_html($icon[$r['status']] ?? '●'),
            esc_html($r['label']),
            esc_html($r['detail'])
        );
    }
    echo '</div></div>';
}

/**
 * 近 7 天攻击数的迷你柱状图（纯 div，不依赖 JS）。
 */
function xzs_mini_bars(array $trend): string
{
    if (!$trend) {
        return '<div class="xzs-empty">暂无数据</div>';
    }
    $max = 1;
    foreach ($trend as $d) {
        $max = max($max, (int) $d['attacks']);
    }
    $out = '<div class="xzs-spark">';
    foreach ($trend as $d) {
        $h = (int) round(((int) $d['attacks'] / $max) * 100);
        $label = substr((string) $d['date'], 5) . '：' . (int) $d['attacks'] . ' 次';
        $out .= sprintf(
            '<span class="xzs-spark-bar" style="height:%d%%" title="%s"></span>',
            max(3, $h),
            esc_attr($label)
        );
    }
    return $out . '</div>';
}

function xzs_cat_label(string $cat): string
{
    $map = [
        'scanner'   => '路径探测',
        'injection' => '注入尝试',
        'login'     => '登录爆破',
        'enumerate' => '用户枚举',
        'scan404'   => '404 扫描',
    ];
    return $map[$cat] ?? $cat;
}

function xzs_render_widget(): void
{
    $stats  = xzs_read_json('stats.json');
    $today  = $stats['today'] ?? [];
    $trend  = $stats['trend'] ?? [];
    $bans   = xzs_active_bans();
    $f2b    = xzs_f2b();

    $requests = (int) ($today['requests'] ?? 0);
    $attacks  = (int) ($today['attacks'] ?? 0);
    $rate     = $requests > 0 ? round($attacks / $requests * 100, 1) : 0;
    $blocked  = count($bans) + (int) $f2b['total_banned'];

    echo '<div class="xzs-widget">';

    $notice = xzs_notice();
    if ($notice) {
        echo '<div class="xzs-warn">' . esc_html($notice['msg']) . '</div>';
    }

    echo '<div class="xzs-kpis">';
    printf('<div class="xzs-kpi"><b>%s</b><span>今日攻击</span></div>', esc_html(number_format($attacks)));
    printf('<div class="xzs-kpi"><b>%s</b><span>今日请求</span></div>', esc_html(number_format($requests)));
    printf('<div class="xzs-kpi"><b>%s%%</b><span>攻击占比</span></div>', esc_html($rate));
    printf('<div class="xzs-kpi"><b>%s</b><span>当前封禁</span></div>', esc_html($blocked));
    echo '</div>';

    // 仪表盘上只放"有没有组件挂了"的一行摘要，细节进完整看板。
    // 这比把 6 行红绿灯塞进小工具更实用——小工具是扫一眼的地方。
    $bad = [];
    foreach (xzs_components() as $c) {
        if ($c['status'] !== 'ok') {
            $bad[] = $c;
        }
    }
    if ($bad) {
        echo '<div class="xzs-block"><div class="xzs-block-title">组件状态</div>';
        foreach ($bad as $c) {
            printf(
                '<div class="xzs-comp-row xzs-comp-%s"><span class="xzs-dot">●</span>'
                . '<span class="xzs-comp-name">%s</span><span class="xzs-comp-detail">%s</span></div>',
                esc_attr($c['status']),
                esc_html($c['label']),
                esc_html($c['detail'])
            );
        }
        echo '</div>';
    } else {
        echo '<div class="xzs-block"><div class="xzs-block-title">组件状态</div>'
            . '<div class="xzs-allok">所有组件正常</div></div>';
    }

    echo '<div class="xzs-block"><div class="xzs-block-title">近 7 天攻击</div>';
    echo xzs_mini_bars($trend); // phpcs:ignore WordPress.Security.EscapeOutput
    echo '</div>';

    $ips = $today['ips'] ?? [];
    if ($ips) {
        echo '<div class="xzs-block"><div class="xzs-block-title">今日 TOP 攻击来源</div><table class="xzs-mini-table"><tbody>';
        foreach (array_slice($ips, 0, 5) as $row) {
            $cats = array_map('xzs_cat_label', (array) ($row['cats'] ?? []));
            printf(
                '<tr><td class="xzs-mono">%s</td><td class="xzs-num">%s</td><td class="xzs-tag">%s</td></tr>',
                esc_html($row['ip']),
                esc_html(number_format((int) $row['n'])),
                esc_html(implode(' / ', $cats))
            );
        }
        echo '</tbody></table></div>';
    } else {
        echo '<div class="xzs-empty">今日暂无攻击记录</div>';
    }

    printf(
        '<p class="xzs-more"><a href="%s">查看完整看板 →</a></p>',
        // 页面挂在仪表盘下，路径是 index.php?page=…；写成 admin.php 会 404
        esc_url(admin_url('index.php?page=xz-sentinel'))
    );
    echo '</div>';
}

/* ------------------------------------------------------------------ 菜单页 */

/**
 * 挂在「仪表盘」下面，不占侧栏顶级位。
 *
 * 理由：这是个看状态的页面，不是独立功能区。顶级菜单越少越好，
 * 而"今天谁在打"本来就该在仪表盘附近看。
 *
 * 注意 slug 仍是 xz-sentinel（数据目录、systemd unit、脚本名都按它命名），
 * 只改显示名。页面 URL 会变成 index.php?page=xz-sentinel。
 */
function xzs_register_menu(): void
{
    add_submenu_page(
        'index.php',
        '站点防护',
        '站点防护',
        'manage_options',
        'xz-sentinel',
        'xzs_render_page'
    );
}

add_action('admin_menu', 'xzs_register_menu');

function xzs_render_page(): void
{
    if (!current_user_can('manage_options')) {
        wp_die('权限不足');
    }

    $stats = xzs_read_json('stats.json');
    $f2b   = xzs_f2b();
    $rows  = xzs_ban_rows();
    $notice = xzs_notice();

    $payload = [
        'today'  => $stats['today'] ?? [],
        'trend'  => $stats['trend'] ?? [],
        'cats'   => [
            'scanner'   => '路径探测',
            'injection' => '注入尝试',
            'login'     => '登录爆破',
            'enumerate' => '用户枚举',
            'scan404'   => '404 扫描',
        ],
        'f2b'    => $f2b,
        'bans'   => $rows,
        'nonce'  => wp_create_nonce('xzs_action'),
        'ajax'   => admin_url('admin-ajax.php'),
    ];

    $today  = $payload['today'];
    $req    = (int) ($today['requests'] ?? 0);
    $atk    = (int) ($today['attacks'] ?? 0);
    $rate   = $req > 0 ? round($atk / $req * 100, 1) : 0;
    ?>
    <div class="wrap xzs-wrap">
        <h1>站点防护</h1>

        <?php if ($notice) : ?>
            <div class="notice notice-<?php echo $notice['level'] === 'error' ? 'error' : 'warning'; ?>">
                <p><?php echo esc_html($notice['msg']); ?></p>
            </div>
        <?php endif; ?>

        <div class="xzs-cards">
            <div class="xzs-card"><span>今日攻击</span><b><?php echo esc_html(number_format($atk)); ?></b></div>
            <div class="xzs-card"><span>今日请求</span><b><?php echo esc_html(number_format($req)); ?></b></div>
            <div class="xzs-card"><span>攻击占比</span><b><?php echo esc_html($rate); ?>%</b></div>
            <div class="xzs-card"><span>nginx 封禁</span><b><?php echo esc_html(count(xzs_active_bans())); ?></b></div>
            <div class="xzs-card"><span>fail2ban 封禁</span><b><?php echo esc_html((int) $f2b['total_banned']); ?></b></div>
            <?php $ck = xzs_cloud(); if ($ck['count'] > 0) : ?>
            <div class="xzs-card"><span>腾讯云来源 IP</span><b><?php echo esc_html($ck['count']); ?></b></div>
            <?php endif; ?>
            <?php if ((int) ($today['throttled'] ?? 0) > 0) : ?>
            <div class="xzs-card xzs-card-warn"><span>今日限流拦截</span><b><?php echo esc_html(number_format((int) $today['throttled'])); ?></b></div>
            <?php endif; ?>
        </div>

        <?php xzs_render_components(); ?>

        <div class="xzs-grid2">
            <div class="xzs-panel">
                <h2>近 7 天攻击趋势</h2>
                <div id="xzs-trend" class="xzs-chart"></div>
            </div>
            <div class="xzs-panel">
                <h2>今日 24 小时分布</h2>
                <div id="xzs-hours" class="xzs-chart"></div>
            </div>
        </div>

        <div class="xzs-panel">
            <h2>攻击类型</h2>
            <div id="xzs-cats" class="xzs-cats"></div>
        </div>

        <div class="xzs-panel">
            <h2>响应状态码 <small>（404 洪水是扫描的主信号，429/503 说明限流在起作用）</small></h2>
            <div id="xzs-status" class="xzs-cats"></div>
        </div>

        <div class="xzs-panel">
            <h2>疑似扫描 <small>（404/403 洪水。按 404 占比区分爬虫与扫描器）</small></h2>
            <table class="widefat striped xzs-table">
                <thead><tr><th>IP</th><th>404 次数</th><th>总请求</th><th>404 占比</th><th>判定</th><th>封禁状态</th><th>操作</th></tr></thead>
                <tbody>
                <?php if (empty($today['suspects'])) : ?>
                    <tr><td colspan="7" class="xzs-empty">暂无 404/403 洪水</td></tr>
                <?php else : ?>
                    <?php foreach ($today['suspects'] as $s) : ?>
                        <?php
                        $bs = xzs_ban_status((string) $s['ip']);
                        $exempt = !empty($s['exempt']) || xzs_is_reserved((string) $s['ip']);
                        $kind = (string) ($s['kind'] ?? 'unknown');
                        $ratio = (float) ($s['ratio'] ?? 0);
                        $kind_label = $kind === 'crawler' ? '爬虫'
                            : ($kind === 'scanner' ? '扫描器' : '待确认');
                        $kind_cls = $kind === 'crawler' ? 'off'
                            : ($kind === 'scanner' ? 'warn' : 'off');
                        ?>
                        <tr>
                            <td class="xzs-mono"><?php echo esc_html($s['ip']); ?></td>
                            <td><?php echo esc_html(number_format((int) ($s['s404'] ?? 0))); ?></td>
                            <td><?php echo esc_html(number_format((int) ($s['total'] ?? 0))); ?></td>
                            <td><?php echo esc_html(round($ratio * 100)); ?>%</td>
                            <td>
                                <span class="xzs-badge xzs-badge-<?php echo esc_attr($kind_cls); ?>"
                                      title="<?php echo esc_attr((string) ($s['note'] ?? '')); ?>"><?php
                                    echo esc_html($kind_label); ?></span>
                            </td>
                            <td>
                                <span class="xzs-badge xzs-badge-<?php echo esc_attr($bs['cls']); ?>"><?php
                                echo esc_html($bs['label']); ?></span>
                                <?php if ($bs['state'] === 'blocked') : ?>
                                    <div class="xzs-hint" style="margin-top:3px;"><?php
                                        echo ($policy['scope'] === 'all') ? '全端口封禁' : '仅网站端口';
                                    ?></div>
                                <?php endif; ?>
                            </td>
                            <td>
                                <?php if ($bs['state'] !== 'none') : ?>
                                    <span class="xzs-hint"><?php
                                        echo $bs['state'] === 'pending' ? '等待生效' : '无需操作'; ?></span>
                                <?php elseif ($exempt) : ?>
                                    <span class="xzs-hint" title="回环/内网/自己的 IP，封了会连累本机">本机或内网 · 不封</span>
                                <?php elseif ($kind === 'crawler') : ?>
                                    <span class="xzs-hint" title="404 占比低，判断为正常抓取">爬虫不建议封</span>
                                <?php else : ?>
                                    <button class="button button-small xzs-ban"
                                            data-ip="<?php echo esc_attr($s['ip']); ?>"
                                            data-reason="404scan">封禁</button>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
            <p class="xzs-foot">
                判据：404 占比超过 80% 判扫描器；自称知名爬虫且占比低判爬虫。
                分界按本站实测标定——扫描器 96–97%，正常爬虫 0–24%，中间留足余量，宁可漏封不可错封。
                <strong>这张表只提示，不会自动封禁</strong>——封不封由你点按钮决定，或由腾讯云告警那一区来。
            </p>
        </div>

        <div class="xzs-panel">
            <h2>今日攻击来源 <small>（按次数排序，最多 50 条）</small></h2>
            <table class="widefat striped xzs-table">
                <thead><tr><th>IP</th><th>次数</th><th>封禁状态</th><th>类型</th><th>首次</th><th>最近</th><th>操作</th></tr></thead>
                <tbody>
                <?php if (empty($today['ips'])) : ?>
                    <tr><td colspan="7" class="xzs-empty">今日暂无攻击记录</td></tr>
                <?php else : ?>
                    <?php foreach ($today['ips'] as $row) : ?>
                        <?php $bs = xzs_ban_status((string) $row['ip']); ?>
                        <tr>
                            <td class="xzs-mono"><?php echo esc_html($row['ip']); ?></td>
                            <td><?php echo esc_html(number_format((int) $row['n'])); ?></td>
                            <td><span class="xzs-badge xzs-badge-<?php echo esc_attr($bs['cls']); ?>"><?php
                                echo esc_html($bs['label']); ?></span></td>
                            <td><?php
                                $cats = array_map('xzs_cat_label', (array) ($row['cats'] ?? []));
                                echo esc_html(implode(' / ', $cats));
                            ?></td>
                            <td class="xzs-mono"><?php echo esc_html($row['first']); ?></td>
                            <td class="xzs-mono"><?php echo esc_html($row['last']); ?></td>
                            <td>
                                <?php if ($bs['state'] === 'none') : ?>
                                    <button class="button button-small xzs-ban"
                                            data-ip="<?php echo esc_attr($row['ip']); ?>"
                                            data-reason="<?php echo esc_attr(implode(',', (array) ($row['cats'] ?? []))); ?>">封禁</button>
                                <?php else : ?>
                                    <span class="xzs-hint"><?php
                                        echo $bs['state'] === 'pending' ? '等待生效' : '无需操作'; ?></span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
            <div class="xzs-pager" id="xzs-ban-pager"></div>
        </div>

        <div class="xzs-panel">
            <h2>黑名单</h2>
            <div class="xzs-addbar">
                <input type="text" id="xzs-ip" class="regular-text" placeholder="IP 或 CIDR，例如 1.2.3.4 或 203.0.113.0/24">
                <input type="text" id="xzs-reason" class="regular-text" placeholder="原因（可选）">
                <button class="button button-primary" id="xzs-add">加入黑名单</button>
                <span id="xzs-msg" class="xzs-msg"></span>
            </div>
            <div class="xzs-filter-bar">
                <label>按来源筛选：
                    <select id="xzs-filter-source">
                        <option value="">全部来源（<?php echo esc_html(count($rows)); ?>）</option>
                        <option value="admin">后台录入</option>
                        <option value="cloud">腾讯云告警</option>
                        <option value="manual">SSH 手工</option>
                        <option value="auto">来源未知</option>
                    </select>
                </label>
                <input type="search" id="xzs-filter-ip" placeholder="筛选 IP（支持片段）">
                <span class="xzs-hint" id="xzs-filter-count"></span>
            </div>

            <table class="widefat striped xzs-table">
                <thead><tr><th>IP</th><th>来源</th><th>原因</th><th>加入时间</th><th>生效</th><th>操作</th></tr></thead>
                <tbody id="xzs-ban-tbody">
                <?php if (empty($rows)) : ?>
                    <tr><td colspan="6" class="xzs-empty">黑名单为空</td></tr>
                <?php else : ?>
                    <?php foreach ($rows as $r) : ?>
                        <tr data-source="<?php echo esc_attr($r['source']); ?>" data-ip="<?php echo esc_attr($r['ip']); ?>">
                            <td class="xzs-mono"><?php echo esc_html($r['ip']); ?></td>
                            <td><span class="xzs-src xzs-src-<?php echo esc_attr($r['source']); ?>"><?php
                                $src = [
                                    'admin'  => '后台录入',
                                    'manual' => 'SSH 手工',
                                    'cloud'  => '腾讯云告警',
                                    'auto'   => '来源未知',
                                ];
                                echo esc_html($src[$r['source']] ?? $r['source']);
                            ?></span></td>
                            <td><?php echo esc_html($r['reason']); ?></td>
                            <td class="xzs-mono"><?php echo esc_html($r['added_at']); ?></td>
                            <td><?php echo $r['active'] ? '<span class="xzs-on">已生效</span>' : '<span class="xzs-off">等待下发</span>'; ?></td>
                            <td>
                                <?php if ($r['source'] === 'admin' || $r['source'] === 'cloud') : ?>
                                    <button class="button button-small xzs-unban" data-ip="<?php echo esc_attr($r['ip']); ?>">解除</button>
                                <?php else : ?>
                                    <span class="xzs-hint">需在服务器修改</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>

        <div class="xzs-panel">
            <h2>腾讯云检测到的攻击 <small>（主机安全报的，这里负责封住它）</small></h2>
            <?php
            $cloud = xzs_cloud();
            $gap   = xzs_cloud_gap();
            $policy = xzs_policy();
            $scopeSt = xzs_scope_state();
            ?>
            <div class="xzs-import-box">
                <div class="xzs-import-row">
                    <strong>导入攻击数据</strong>
                    <input type="file" id="xzs-import-file" accept=".xlsx,.xlsm,.csv,.txt">
                    <button class="button button-primary" id="xzs-import-upload">上传并自动封禁</button>
                    <span class="xzs-hint">支持腾讯云控制台「网络攻击」导出的 xlsx / csv / txt；重复导入同一文件不会重复累加次数</span>
                </div>
                <div class="xzs-import-row">
                    <input type="url" id="xzs-import-url" style="width:440px;max-width:100%;" placeholder="或粘贴腾讯云导出任务的下载链接（https://...cos...）">
                    <button class="button" id="xzs-import-link">从链接导入</button>
                    <span class="xzs-hint">腾讯云下载链接有时效，过期返回 403 时请重新点一次「导出」复制新链接</span>
                </div>
                <div id="xzs-import-result" class="xzs-import-result" style="display:none;"></div>

                <div class="xzs-scope-row">
                    <strong>封禁范围</strong>
                    <label><input type="radio" name="xzs-scope" value="all" <?php echo $policy['scope'] === 'all' ? 'checked' : ''; ?>> 全端口封禁（nginx + iptables/ipset，拦所有入站端口与协议）</label>
                    <label><input type="radio" name="xzs-scope" value="web" <?php echo $policy['scope'] === 'web' ? 'checked' : ''; ?>> 仅网站端口（只写 nginx deny.conf，拦 HTTP 请求）</label>
                    <button class="button button-small" id="xzs-scope-save">保存范围</button>
                    <button class="button button-small" id="xzs-kick">立即重新下发</button>
                </div>
                <div class="xzs-hint xzs-scope-meta">
                    下发方式：导入/修改后几秒内自动生效（systemd 监听触发），另有 60 秒定时器兜底。
                    全端口防火墙状态：
                    <?php if (!empty($scopeSt)) : ?>
                        <?php echo !empty($scopeSt['ok']) ? '<span class="xzs-on">正常</span>' : '<span class="xzs-off">异常</span>'; ?>
                        （ipset <?php echo esc_html((int) ($scopeSt['set_entries'] ?? 0)); ?> 个网段，
                        iptables 全端口规则<?php echo !empty($scopeSt['iptables_rule']) ? '已挂载' : '未挂载'; ?>）
                        <?php if (!empty($scopeSt['error'])) : ?>
                            — <?php echo esc_html((string) $scopeSt['error']); ?>
                        <?php endif; ?>
                    <?php else : ?>
                        未检测到 scope.sh 运行状态，请运行新版 bin/install.sh 安装全端口封禁组件。
                    <?php endif; ?>
                </div>
            </div>

            <?php if (empty($cloud['events'])) : ?>
                <p class="xzs-empty">
                    还没有腾讯云告警数据。可直接用上方「上传并自动封禁」或「从链接导入」。<br>
                    或者把控制台「网络攻击」页导出的 xlsx 放进
                    <code><?php echo esc_html(xzs_base()); ?>/cloud-inbox/</code>，
                    30 分钟内也会自动导入并下发封禁；<br>
                    或者在服务器上配好密钥后跑
                    <code>cloud.py --pull</code> 直接调 API 拉取。
                </p>
            <?php else : ?>
                <div class="xzs-cards xzs-cards-sub">
                    <div class="xzs-card"><span>来源 IP</span><b><?php echo esc_html($cloud['count']); ?></b></div>
                    <div class="xzs-card"><span>攻击次数</span><b><?php echo esc_html(number_format($cloud['total'])); ?></b></div>
                    <div class="xzs-card"><span>已落地封禁</span><b><?php echo esc_html($gap['landed']); ?>/<?php echo esc_html($gap['total']); ?></b></div>
                    <div class="xzs-card <?php echo $gap['missing'] ? 'xzs-card-warn' : ''; ?>">
                        <span>未落地</span><b><?php echo esc_html(count($gap['missing'])); ?></b></div>
                </div>

                <?php if ($gap['missing']) : ?>
                    <p class="xzs-warn-text">
                        有 <?php echo esc_html(count($gap['missing'])); ?> 个来源 IP 腾讯云报过、但这台机器还没封：
                        <span class="xzs-mono"><?php
                            echo esc_html(implode(' ', array_slice($gap['missing'], 0, 8)));
                            echo count($gap['missing']) > 8 ? ' …' : '';
                        ?></span><br>
                        常见原因：cloud.json 刚导入还没到下一轮下发（60 秒），
                        或者 deny.conf 没被 nginx include。
                    </p>
                <?php endif; ?>

                <table class="widefat striped xzs-table">
                    <thead><tr>
                        <th>来源 IP</th><th>攻击次数</th><th>端口</th><th>漏洞/手法</th>
                        <th>最近一次</th><th>封禁状态</th><th>操作</th>
                    </tr></thead>
                    <tbody id="xzs-cloud-tbody">
                    <?php foreach ($cloud['events'] as $e) : ?>
                        <?php
                        $bs = xzs_ban_status($e['ip']);
                        $exempt = xzs_is_reserved($e['ip']);
                        ?>
                        <tr data-pageable="1">
                            <td class="xzs-mono"><?php echo esc_html($e['ip']); ?></td>
                            <td><?php echo esc_html(number_format($e['count'])); ?></td>
                            <td class="xzs-mono"><?php echo esc_html(implode(' ', $e['ports'])); ?></td>
                            <td><?php
                                $v = implode('；', array_slice($e['vulns'], 0, 2));
                                echo esc_html($v !== '' ? $v : '—');
                            ?></td>
                            <td class="xzs-mono"><?php echo esc_html($e['last']); ?></td>
                            <td><span class="xzs-badge xzs-badge-<?php echo esc_attr($bs['cls']); ?>"><?php
                                echo esc_html($bs['label']); ?></span></td>
                            <td>
                                <?php if ($bs['state'] !== 'none') : ?>
                                    <span class="xzs-hint"><?php
                                        echo $bs['state'] === 'pending' ? '等待生效' : '无需操作'; ?></span>
                                <?php elseif ($exempt) : ?>
                                    <span class="xzs-hint">保留地址 · 不封</span>
                                <?php else : ?>
                                    <button class="button button-small xzs-ban"
                                            data-ip="<?php echo esc_attr($e['ip']); ?>"
                                            data-reason="cloud">封禁</button>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                <div class="xzs-pager" id="xzs-cloud-pager"></div>
                <p class="xzs-foot">
                    数据来自腾讯云主机安全，最后同步 <?php
                        echo esc_html($cloud['updated_human'] !== '' ? $cloud['updated_human'] : '—'); ?>
                    （<?php echo esc_html($cloud['source']); ?> 来源，保留 <?php
                        echo esc_html($cloud['keep_days']); ?> 天）。<br>
                    腾讯云只负责发现、不负责封禁，所以它那边这 <?php echo esc_html($cloud['count']); ?> 个来源 IP 会一直是「待处理」——
                    真正拦住它们的是下面这份 deny.conf。两边对不上就是闭环断了。
                </p>
            <?php endif; ?>
        </div>

        <div class="xzs-panel">
            <h2>fail2ban 状态 <small>（系统层，走 iptables）</small></h2>
            <table class="widefat striped xzs-table">
                <thead><tr><th>Jail</th><th>当前失败</th><th>累计失败</th><th>当前封禁</th><th>累计封禁</th><th>封禁 IP</th></tr></thead>
                <tbody>
                <?php if (empty($f2b['jails'])) : ?>
                    <tr><td colspan="6" class="xzs-empty">未读取到 fail2ban 状态</td></tr>
                <?php else : ?>
                    <?php foreach ($f2b['jails'] as $j) : ?>
                        <tr>
                            <td class="xzs-mono"><?php echo esc_html($j['jail']); ?></td>
                            <td><?php echo esc_html((int) $j['failed']); ?></td>
                            <td><?php echo esc_html(number_format((int) $j['total_failed'])); ?></td>
                            <td><?php echo esc_html((int) $j['banned']); ?></td>
                            <td><?php echo esc_html(number_format((int) $j['total_banned'])); ?></td>
                            <td class="xzs-mono"><?php echo esc_html(implode(' ', (array) $j['ips'])); ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
            <?php if (!empty($f2b['generated_at'])) : ?>
                <p class="xzs-foot">状态导出时间：<?php echo esc_html($f2b['generated_at']); ?></p>
            <?php endif; ?>
        </div>

        <p class="xzs-foot">
            数据目录 <code><?php echo esc_html(xzs_base()); ?></code>　·　
            统计更新于 <?php echo xzs_stats_age() >= 0 ? esc_html(human_time_diff(time() - xzs_stats_age())) . '前' : '未知'; ?>
        </p>
    </div>

    <script>window.XZS_DATA = <?php
        // JSON_HEX_TAG 等是必须的：payload 里带 ua（来自 access log，攻击者可控）。
        // 只用 wp_json_encode 不转义 <，UA 写成 </script><img src=x onerror=...>
        // 就能在管理员后台执行。这是面向前台的日志内容，必须当外部输入处理。
        echo wp_json_encode(
            $payload,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
            | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
        );
    ?>;</script>
    <?php
    wp_enqueue_script('xzs-admin', XZS_URL . 'assets/admin.js', [], XZS_VERSION, true);
}

/* ------------------------------------------------------------------ AJAX */

function xzs_ajax_guard(): void
{
    check_ajax_referer('xzs_action', 'nonce');
    if (!current_user_can('manage_options')) {
        wp_send_json_error(['msg' => '权限不足'], 403);
    }
}

function xzs_ajax_add(): void
{
    xzs_ajax_guard();
    $ip = isset($_POST['ip']) ? sanitize_text_field(wp_unslash($_POST['ip'])) : '';
    $reason = isset($_POST['reason']) ? sanitize_text_field(wp_unslash($_POST['reason'])) : '';
    // 前端二次确认后带上 confirm=1 才真的写
    $confirmed = !empty($_POST['confirm']) && (string) $_POST['confirm'] === '1';

    // 会封到自己的情况先不写，回一个需要确认的响应，让前端弹框。
    // 这不是拒绝操作，只是要求多按一次——管理员确实要封自己也是合法的。
    $danger = xzs_self_lock_reason($ip);
    if ($danger !== null && !$confirmed) {
        wp_send_json_error([
            'msg'     => $danger,
            'need_confirm' => 1,
            'ip'      => $ip,
        ]);
    }

    $r = xzs_add_ban($ip, $reason);
    if ($r['ok']) {
        $r['warning'] = $danger; // 封成功了但确实可能自锁，前端提示一下
    }
    $r['ok'] ? wp_send_json_success($r) : wp_send_json_error($r);
}

add_action('wp_ajax_xzs_add_ban', 'xzs_ajax_add');

function xzs_ajax_remove(): void
{
    xzs_ajax_guard();
    $ip = isset($_POST['ip']) ? sanitize_text_field(wp_unslash($_POST['ip'])) : '';
    $r = xzs_remove_ban($ip);
    $r['ok'] ? wp_send_json_success($r) : wp_send_json_error($r);
}

add_action('wp_ajax_xzs_remove_ban', 'xzs_ajax_remove');

function xzs_ajax_import_cloud_file(): void
{
    xzs_ajax_guard();
    if (empty($_FILES['file']) || !is_array($_FILES['file'])) {
        wp_send_json_error(['msg' => '没有收到上传文件'], 400);
    }
    $f = $_FILES['file'];
    $err = (int) ($f['error'] ?? UPLOAD_ERR_NO_FILE);
    if ($err !== UPLOAD_ERR_OK) {
        $why = $err === UPLOAD_ERR_INI_SIZE || $err === UPLOAD_ERR_FORM_SIZE
            ? '文件超过 PHP 上传大小限制（可在宝塔 PHP 设置里把 upload_max_filesize 调到 50M）'
            : '文件上传失败（错误码 ' . $err . '）';
        wp_send_json_error(['msg' => $why], 400);
    }
    $tmp = (string) ($f['tmp_name'] ?? '');
    if ($tmp === '' || !is_uploaded_file($tmp)) {
        wp_send_json_error(['msg' => '非法的上传临时文件'], 400);
    }
    if ((int) ($f['size'] ?? 0) > 20 * 1024 * 1024) {
        wp_send_json_error(['msg' => '文件超过 20MB 上限'], 400);
    }
    $name = isset($f['name']) ? sanitize_file_name(wp_unslash((string) $f['name'])) : 'import.xlsx';
    $r = xzs_ci_import_file($tmp, $name);
    if (!empty($r['ok'])) {
        $r['msg'] .= '，正在下发封禁（几秒内生效）';
        wp_send_json_success($r);
    }
    wp_send_json_error($r);
}
add_action('wp_ajax_xzs_import_cloud_file', 'xzs_ajax_import_cloud_file');

function xzs_ajax_import_cloud_url(): void
{
    xzs_ajax_guard();
    // 注意不能用 sanitize_text_field：它会删掉 URL 里的 %2F 等百分号编码，弄坏腾讯云 COS 的签名参数
    $url = isset($_POST['url']) ? str_replace(["\r", "\n", ' '], '', trim(wp_unslash((string) $_POST['url']))) : '';
    $r = xzs_ci_import_url($url);
    if (!empty($r['ok'])) {
        $r['msg'] .= '，正在下发封禁（几秒内生效）';
        wp_send_json_success($r);
    }
    wp_send_json_error($r);
}
add_action('wp_ajax_xzs_import_cloud_url', 'xzs_ajax_import_cloud_url');

function xzs_ajax_save_policy(): void
{
    xzs_ajax_guard();
    $scope = isset($_POST['scope']) ? trim((string) wp_unslash($_POST['scope'])) : '';
    $r = xzs_save_policy($scope);
    $r['ok'] ? wp_send_json_success($r) : wp_send_json_error($r);
}
add_action('wp_ajax_xzs_save_policy', 'xzs_ajax_save_policy');

function xzs_ajax_kick_export(): void
{
    xzs_ajax_guard();
    // 更新 policy.json 的时间戳字段，触发 systemd PathChanged 立即跑一次 export.sh
    $p = xzs_policy();
    $r = xzs_save_policy($p['scope']);
    $r['ok'] ? wp_send_json_success($r) : wp_send_json_error($r);
}
add_action('wp_ajax_xzs_kick_export', 'xzs_ajax_kick_export');

/* ------------------------------------------------------------------ 激活检查 */

function xzs_activate(): void
{
    $base = xzs_base();
    if (!is_dir($base)) {
        set_transient('xzs_activate_notice', '数据目录 ' . $base . ' 不存在，请先运行 bin/install.sh。', 60);
    } elseif (!is_writable(xzs_path('admin.json'))) {
        set_transient('xzs_activate_notice', 'admin.json 不可写，黑名单录入会失败。检查属主是否为 www。', 60);
    }
}

register_activation_hook(__FILE__, 'xzs_activate');

add_action('admin_notices', function () {
    $msg = get_transient('xzs_activate_notice');
    if ($msg) {
        delete_transient('xzs_activate_notice');
        echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html($msg) . '</p></div>';
    }
});
