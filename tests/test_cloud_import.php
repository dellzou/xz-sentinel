<?php
/**
 * 网页导入（cloud-import.php）与 data.php 联动验证：
 *   - 真实 OOXML xlsx（sharedStrings）解析
 *   - 保留地址 / self.txt 白名单跳过，不封内网与自己
 *   - 同一文件重复导入幂等（次数不累加）
 *   - web-cloud.json 与 cloud.json 同时存在时 xzs_cloud() 合并不翻倍
 *   - 解封腾讯云来源 IP（unban-ignore.json）后不再出现在黑名单与应有封禁中
 *   - 封禁范围策略 policy.json 读写
 *
 * 用法：php tests/test_cloud_import.php（可在 Linux 服务器上直接跑，会自建自删夹具目录）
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

$base = __DIR__ . '/.test-cloud-import';
if (!defined('XZ_SENTINEL_BASE')) {
    define('XZ_SENTINEL_BASE', $base);
}

require dirname(__DIR__) . '/includes/data.php';
require dirname(__DIR__) . '/includes/cloud-import.php';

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

function rrmdir(string $dir): void {
    if (!is_dir($dir)) return;
    foreach (scandir($dir) as $f) {
        if ($f === '.' || $f === '..') continue;
        $p = $dir . '/' . $f;
        is_dir($p) ? rrmdir($p) : unlink($p);
    }
    rmdir($dir);
}

function make_xlsx(string $path, array $rows): void {
    $strings = [];
    $smap = [];
    foreach ($rows as $row) {
        foreach ($row as $val) {
            $v = (string) $val;
            if (!isset($smap[$v])) {
                $smap[$v] = count($strings);
                $strings[] = $v;
            }
        }
    }
    $colName = function (int $i): string {
        $s = '';
        $i++;
        while ($i > 0) {
            $s = chr(65 + (($i - 1) % 26)) . $s;
            $i = intdiv($i - 1, 26);
        }
        return $s;
    };
    $sheetRows = '';
    foreach ($rows as $rIdx => $row) {
        $rn = $rIdx + 1;
        $sheetRows .= "<row r=\"$rn\">";
        foreach ($row as $cIdx => $val) {
            $ref = $colName($cIdx) . $rn;
            $si = $smap[(string) $val];
            $sheetRows .= "<c r=\"$ref\" t=\"s\"><v>$si</v></c>";
        }
        $sheetRows .= "</row>";
    }
    $siXml = '';
    foreach ($strings as $s) {
        $siXml .= '<si><t>' . htmlspecialchars($s, ENT_XML1) . '</t></si>';
    }
    $z = new ZipArchive();
    $z->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE);
    $z->addFromString('[Content_Types].xml',
        '<?xml version="1.0" encoding="UTF-8"?>'
        . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        . '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        . '<Default Extension="xml" ContentType="application/xml"/>'
        . '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        . '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        . '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
        . '</Types>');
    $z->addFromString('_rels/.rels',
        '<?xml version="1.0" encoding="UTF-8"?>'
        . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        . '</Relationships>');
    $z->addFromString('xl/workbook.xml',
        '<?xml version="1.0" encoding="UTF-8"?>'
        . '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        . '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>');
    $z->addFromString('xl/_rels/workbook.xml.rels',
        '<?xml version="1.0" encoding="UTF-8"?>'
        . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        . '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
        . '</Relationships>');
    $z->addFromString('xl/sharedStrings.xml',
        '<?xml version="1.0" encoding="UTF-8"?>'
        . '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="' . count($strings) . '" uniqueCount="' . count($strings) . '">'
        . $siXml . '</sst>');
    $z->addFromString('xl/worksheets/sheet1.xml',
        '<?xml version="1.0" encoding="UTF-8"?>'
        . '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        . $sheetRows . '</sheetData></worksheet>');
    $z->close();
}

echo "=== 网页导入 cloud-import 测试 ===\n";
rrmdir($base);
mkdir($base . '/state', 0777, true);
file_put_contents($base . '/self.txt', "192.0.2.99\n");
file_put_contents($base . '/manual.txt', "");
file_put_contents($base . '/admin.json', '{"bans":[]}' . "\n");
// 预建暂存文件（模拟 install.sh 预建，验证 LOCK_EX 就地覆盖）
file_put_contents($base . '/web-cloud.json', '{"schema":2,"keep_days":30,"records":[],"events":[],"batches":[],"updated_at":0}' . "\n");
file_put_contents($base . '/unban-ignore.json', '{"bans":[]}' . "\n");

// 1. 真实 xlsx 上传导入
$nowStr = date('Y-m-d H:i:s', time() - 3600);
$rows = [
    ['来源IP', '攻击次数', '目标端口', '漏洞名称', '攻击时间', '地址', '攻击状态', '处理状态'],
    ['203.0.113.201', '15', '22,3306', 'SSH暴力破解', $nowStr, '美国', '尝试攻击', '待处理'],
    ['203.0.113.201', '15', '80', 'Web攻击', date('Y-m-d H:i:s', time() - 1800), '美国', '尝试攻击', '待处理'],
    ['198.51.100.77', '8', '443', 'Laravel信息泄露', $nowStr, '新加坡', '尝试攻击', '待处理'],
    ['127.0.0.1', '5', '80', '回环测试', $nowStr, '', '尝试攻击', '待处理'],
    ['192.0.2.99', '5', '80', '白名单测试', $nowStr, '', '尝试攻击', '待处理'],
    ['10.1.2.3', '5', '80', '内网测试', $nowStr, '', '尝试攻击', '待处理'],
];
$xlsxPath = $base . '/upload-test.xlsx';
make_xlsx($xlsxPath, $rows);

$r1 = xzs_ci_import_file($xlsxPath, '腾讯云网络攻击导出.xlsx');
ok(!empty($r1['ok']), 'xlsx 上传解析导入成功', $r1);
ok(($r1['batch_ips'] ?? 0) === 2, '得到 2 个有效攻击来源 IP（127/10/192.0.2.99 均被过滤）', $r1['batch_ips'] ?? null);
ok(($r1['skipped_reserved'] ?? 0) >= 2, '回环与内网保留地址被跳过', $r1['skipped_reserved'] ?? null);
ok(($r1['skipped_self'] ?? 0) >= 1, 'self.txt 白名单地址被跳过', $r1['skipped_self'] ?? null);

$web = json_decode((string) file_get_contents($base . '/web-cloud.json'), true);
ok(count($web['records']) === 3, 'web-cloud.json 存有 3 条事件记录（同 IP 两行未丢）', count($web['records'] ?? []));

// 2. 重复导入同一文件：快照幂等（203.0.113.201 有两条不同端口/时间事件各 15 次，聚合为 30）
$cntOf = function () {
    foreach (xzs_cloud()['events'] as $ev) {
        if ($ev['ip'] === '203.0.113.201') { return (int) $ev['count']; }
    }
    return 0;
};
ok($cntOf() === 30, '首次导入 203.0.113.201 两条不同事件聚合为 30', $cntOf());
$r2 = xzs_ci_import_file($xlsxPath, '腾讯云网络攻击导出.xlsx');
ok(!empty($r2['ok']), '重复导入同一文件也返回成功');
$web2 = json_decode((string) file_get_contents($base . '/web-cloud.json'), true);
ok(count($web2['records']) === 3, '重复导入后 records 仍按指纹去重为 3 条', count($web2['records'] ?? []));
ok($cntOf() === 30, '重复导入后 203.0.113.201 次数仍为 30（未累加翻倍）', $cntOf());
$cloud = xzs_cloud();
ok(count($cloud['events']) === 2, 'xzs_cloud() 汇总只有 2 个来源 IP', count($cloud['events']));

// 3. 模拟 cloud.py 已把同一批事件归档进 cloud.json：合并时不能翻倍
$arch = $cloud['events'];
file_put_contents($base . '/cloud.json', json_encode(['updated_at' => time(), 'keep_days' => 30, 'events' => $arch]));
$cloud2 = xzs_cloud();
ok($cloud2['total'] === $cloud['total'], 'web-cloud.json 与 cloud.json 并存时总次数不翻倍', [$cloud['total'], $cloud2['total']]);

// 4. 黑名单列出来源：导入的腾讯云 IP 即使尚未进 deny.conf 也出现在黑名单里，标为 cloud
$rowsBan = xzs_ban_rows();
$srcByIp = [];
foreach ($rowsBan as $b) { $srcByIp[$b['ip']] = $b['source']; }
ok(($srcByIp['203.0.113.201'] ?? '') === 'cloud', '黑名单中 203.0.113.201 来源标为 cloud', $srcByIp['203.0.113.201'] ?? null);

// 5. 模拟已下发到 deny.conf 后解除封禁 → 写 unban-ignore.json 并从列表消失
file_put_contents($base . '/deny.conf', "deny 203.0.113.201/32;\ndeny 198.51.100.77/32;\n");
$u = xzs_remove_ban('203.0.113.201');
ok(!empty($u['ok']), '对腾讯云来源 IP 执行解除返回成功', $u);
$u2 = xzs_remove_ban('203.0.113.201');
ok(empty($u2['ok']), '对同一 IP 重复解除幂等提示已忽略（不报错混乱）', $u2);
$ign = xzs_ignored_bans();
ok(isset($ign['203.0.113.201/32']), 'unban-ignore.json 记录了豁免网段 203.0.113.201/32', $ign);

$rowsBan2 = xzs_ban_rows();
$foundAfter = false;
foreach ($rowsBan2 as $b) { if ($b['ip'] === '203.0.113.201') $foundAfter = true; }
ok(!$foundAfter, '解除后的腾讯云 IP 立即从黑名单列表消失');

// 模拟 root 侧 export.sh 读 unban-ignore.json 后 deny.conf 已去掉该网段
file_put_contents($base . '/deny.conf', "deny 198.51.100.77/32;\n");
$drift = xzs_deny_drift();
ok(!in_array('203.0.113.201/32', $drift['missing'], true), '解封豁免后一致性检查不把它当成「未下发」', $drift['missing']);

// 6. 手动重新封回该 IP：自动清除豁免
$xzsAdd = function_exists('xzs_add_ban');
$a = $xzsAdd ? xzs_add_ban('203.0.113.201', '手动补封测试') : ['ok' => false];
if ($xzsAdd) {
    ok(!empty($a['ok']) && !isset(xzs_ignored_bans()['203.0.113.201/32']), '手动封回同一 IP 时自动取消豁免', $a);
}

// 7. policy.json 范围读写与默认值
$polDefault = xzs_policy();
ok($polDefault['scope'] === 'all', '未建 policy.json 时默认范围为全端口封禁 all');
$s1 = xzs_save_policy('web');
ok(!empty($s1['ok']) && xzs_policy()['scope'] === 'web', 'policy.json 可切换为仅网站端口 web');
$s2 = xzs_save_policy('all');
ok(!empty($s2['ok']) && xzs_policy()['scope'] === 'all', 'policy.json 可切回全端口 all');
$s3 = xzs_save_policy('evil');
ok(empty($s3['ok']), '非法范围值被拒绝', $s3);

// 8. CSV（GBK 编码）与 TXT 纯 IP 导入
$csvData = "来源IP,攻击次数,目标端口,漏洞名称,攻击时间\n203.0.113.202,6,22,SSH爆破,$nowStr\n";
$csvPath = $base . '/t.csv';
file_put_contents($csvPath, iconv('UTF-8', 'GB18030', $csvData));
$rc = xzs_ci_import_file($csvPath, 't.csv');
ok(!empty($rc['ok']) && ($rc['batch_ips'] ?? 0) === 1, 'GBK 编码 CSV 正常解析', $rc);

$txtPath = $base . '/t.txt';
file_put_contents($txtPath, "198.51.100.78\n198.51.100.79/24\n");
$rt = xzs_ci_import_file($txtPath, 't.txt');
ok(!empty($rt['ok']) && ($rt['batch_ips'] ?? 0) >= 1, 'TXT 纯 IP 列表正常导入', $rt);

// 9. URL 安全边界：拒绝非 http/https 与内网地址（无需外网请求即可验证拦截分支）
if (function_exists('wp_remote_get')) {
    $urlBad = xzs_ci_import_url('http://127.0.0.1/export.xlsx');
    ok(empty($urlBad['ok']), '从链接导入拒绝 127.0.0.1 本机地址', $urlBad);
}

rrmdir($base);
echo "\n" . ($fail === 0 ? "全部通过\n" : "有 $fail 项失败\n");
exit($fail === 0 ? 0 : 1);
