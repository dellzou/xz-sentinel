<?php
/**
 * 腾讯云控制台导出文件的纯 PHP 解析与网页导入暂存（web-cloud.json）。
 *
 * 为什么放在 PHP 里解析一份（而不是让 PHP 调 python）：
 * 宝塔 PHP-FPM 默认禁用 exec/shell_exec/proc_open，且 .user.ini 的 open_basedir
 * 限制路径。网页上传/粘贴链接时必须当场在 PHP-FPM 进程里把文件读出来。
 *
 * 暂存文件为什么叫 web-cloud.json 而不是直接改 cloud.json：
 * cloud.json 由 root 定时器（cloud.py --auto，30 分钟一轮）重写，属主 root。
 * PHP（www）直接改 cloud.json 会被下一轮 root 覆盖，或者属主被改坏。
 * 所以 www 只就地写预创建好的 web-cloud.json（install.sh 已 chown www:www），
 * export.sh 每分钟（或被 kick.path 立即触发）直接把它作为第 5 路来源合并下发；
 * cloud.py 每轮 --auto 再把 web-cloud.json 的明细归档进 cloud.json 并清空暂存。
 * 两端都是「按事件指纹 fp upsert」的快照语义，重复导入同一文件不会重复累加次数。
 */

if (!defined('ABSPATH')) {
    exit;
}

/** 表头别名（与 bin/cloud.py 的 HEADER_MAP 保持一致） */
function xzs_ci_header_map(): array
{
    return [
        'ip'       => ['来源ip', 'srcip', 'attackip', '攻击来源ip', 'ip'],
        'port'     => ['目标端口', 'dstport', 'port', '被攻击端口'],
        'vuln'     => ['漏洞名称', 'vulname', '漏洞', '攻击类型'],
        'location' => ['地址', 'location', '归属地', '来源地'],
        'type'     => ['攻击状态', 'type', '状态'],
        'time'     => ['攻击时间', 'attacktime', 'mergetime', '时间'],
        'count'    => ['攻击次数', 'count', '次数'],
        'status'   => ['处理状态', 'status'],
    ];
}

function xzs_ci_col_index(string $ref): int
{
    if (!preg_match('/([A-Z]+)/i', $ref, $m)) {
        return 0;
    }
    $n = 0;
    foreach (str_split(strtoupper($m[1])) as $ch) {
        $n = $n * 26 + (ord($ch) - 64);
    }
    return max(0, $n - 1);
}

/** 读取 xlsx 第一张工作表，返回二维字符串数组（只依赖 ZipArchive + SimpleXML） */
function xzs_ci_read_xlsx(string $path): array
{
    if (!class_exists('ZipArchive')) {
        throw new RuntimeException('当前 PHP 未安装 zip 扩展，无法读取 .xlsx；请另存为 CSV 后上传');
    }
    $z = new ZipArchive();
    if ($z->open($path) !== true) {
        throw new RuntimeException('无法打开 xlsx 文件（文件可能不完整或不是有效的 Excel）');
    }

    $target = 'xl/worksheets/sheet1.xml';
    $wbRaw = $z->getFromName('xl/workbook.xml');
    $relsRaw = $z->getFromName('xl/_rels/workbook.xml.rels');
    if ($wbRaw !== false && $relsRaw !== false) {
        $wb = simplexml_load_string($wbRaw);
        $rels = simplexml_load_string($relsRaw);
        if ($wb !== false && $rels !== false) {
            $sheets = $wb->xpath('//*[local-name()="sheets"]/*[local-name()="sheet"]');
            if (is_array($sheets) && isset($sheets[0])) {
                $rAttrs = $sheets[0]->attributes('http://schemas.openxmlformats.org/officeDocument/2006/relationships');
                $rid = (string) ($rAttrs['id'] ?? '');
                foreach ($rels->xpath('//*[local-name()="Relationship"]') ?: [] as $rel) {
                    if ((string) $rel['Id'] === $rid) {
                        $t = ltrim((string) $rel['Target'], '/');
                        $target = strpos($t, 'xl/') === 0 ? $t : 'xl/' . $t;
                        break;
                    }
                }
            }
        }
    }

    // 共享字符串表（部分 Excel/WPS 导出用 sharedStrings 而非 inlineStr）
    $shared = [];
    $ssRaw = $z->getFromName('xl/sharedStrings.xml');
    if ($ssRaw !== false) {
        $ss = simplexml_load_string($ssRaw);
        if ($ss !== false) {
            foreach ($ss->xpath('//*[local-name()="si"]') ?: [] as $si) {
                $txt = '';
                foreach ($si->xpath('.//*[local-name()="t"]') ?: [] as $tn) {
                    $txt .= (string) $tn;
                }
                $shared[] = $txt;
            }
        }
    }

    $sheetRaw = $z->getFromName($target);
    $z->close();
    if ($sheetRaw === false) {
        throw new RuntimeException('xlsx 内找不到工作表：' . $target);
    }

    $sx = simplexml_load_string($sheetRaw);
    if ($sx === false) {
        throw new RuntimeException('xlsx 工作表 XML 解析失败');
    }

    $rows = [];
    foreach ($sx->xpath('//*[local-name()="sheetData"]/*[local-name()="row"]') ?: [] as $row) {
        $cells = [];
        foreach ($row->xpath('./*[local-name()="c"]') ?: [] as $c) {
            $ref = (string) ($c['r'] ?? '');
            $idx = $ref !== '' ? xzs_ci_col_index($ref) : count($cells);
            $type = (string) ($c['t'] ?? '');
            $txt = '';
            if ($type === 'inlineStr') {
                foreach ($c->xpath('.//*[local-name()="t"]') ?: [] as $tn) {
                    $txt .= (string) $tn;
                }
            } else {
                $v = $c->xpath('./*[local-name()="v"]');
                $txt = (is_array($v) && isset($v[0])) ? (string) $v[0] : '';
                if ($type === 's' && $txt !== '' && ctype_digit($txt)) {
                    $si = (int) $txt;
                    $txt = $shared[$si] ?? '';
                }
            }
            $cells[$idx] = trim($txt);
        }
        if ($cells) {
            $max = max(array_keys($cells));
            $line = [];
            for ($i = 0; $i <= $max; $i++) {
                $line[] = (string) ($cells[$i] ?? '');
            }
            $rows[] = $line;
        }
    }
    return $rows;
}

/** 读 CSV（兼容 UTF-8 BOM 与 Windows GBK 编码，自动识别逗号/制表符分隔） */
function xzs_ci_read_csv(string $path): array
{
    $raw = file_get_contents($path);
    if ($raw === false) {
        throw new RuntimeException('读取文件失败');
    }
    $raw = preg_replace('/^\xEF\xBB\xBF/', '', $raw);
    if (!mb_check_encoding($raw, 'UTF-8')) {
        $conv = @mb_convert_encoding($raw, 'UTF-8', 'GB18030');
        if (is_string($conv) && mb_check_encoding($conv, 'UTF-8')) {
            $raw = $conv;
        }
    }
    $head = substr($raw, 0, 4096);
    $delim = substr_count($head, "\t") > substr_count($head, ',') ? "\t" : ',';

    $fp = fopen('php://temp', 'r+');
    fwrite($fp, $raw);
    rewind($fp);
    $rows = [];
    while (($r = fgetcsv($fp, 0, $delim)) !== false) {
        if ($r === [null] || $r === false) {
            continue;
        }
        $rows[] = array_map(function ($v) {
            return trim((string) $v);
        }, $r);
    }
    fclose($fp);
    return $rows;
}

/** 纯 IP 列表：一行一个，允许 # 注释、逗号与空白分隔 */
function xzs_ci_read_txt(string $path): array
{
    $rows = [['来源IP']];
    foreach (file($path, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $line = trim(explode('#', $line, 2)[0]);
        if ($line === '') {
            continue;
        }
        foreach (preg_split('/[,\s]+/', $line) as $tok) {
            if ($tok !== '') {
                $rows[] = [$tok];
            }
        }
    }
    return $rows;
}

/** 行映射（口径同 cloud.py 的 map_rows） */
function xzs_ci_map_rows(array $rows): array
{
    if (!$rows) {
        return [];
    }
    $header = array_map(function ($h) {
        return function_exists('mb_strtolower') ? mb_strtolower(trim((string) $h), 'UTF-8') : strtolower(trim((string) $h));
    }, $rows[0]);

    $idx = [];
    foreach (xzs_ci_header_map() as $key => $names) {
        foreach ($header as $i => $h) {
            if (in_array($h, $names, true)) {
                $idx[$key] = $i;
                break;
            }
        }
    }

    if (!isset($idx['ip'])) {
        $out = [];
        foreach ($rows as $row) {
            foreach ($row as $cell) {
                $cell = trim((string) $cell);
                if (preg_match('/^[0-9a-fA-F:.]{3,45}(\/\d+)?$/', $cell) && xzs_norm_cidr($cell) !== null) {
                    $out[] = ['ip' => $cell];
                    break;
                }
            }
        }
        return $out;
    }

    $out = [];
    foreach (array_slice($rows, 1) as $row) {
        $get = function (string $k) use ($row, $idx): string {
            if (!isset($idx[$k]) || !array_key_exists($idx[$k], $row)) {
                return '';
            }
            return trim((string) $row[$idx[$k]]);
        };
        $ip = $get('ip');
        if ($ip === '') {
            continue;
        }
        $out[] = [
            'ip'       => $ip,
            'port'     => $get('port'),
            'vuln'     => $get('vuln'),
            'location' => $get('location'),
            'type'     => $get('type'),
            'time'     => $get('time'),
            'count'    => $get('count'),
            'status'   => $get('status'),
        ];
    }
    return $out;
}

/** 把时间字符串规范成 Y-m-d H:i:s（与 cloud.py 的 records 格式一致） */
function xzs_ci_norm_time(string $t): string
{
    $t = trim($t);
    if ($t === '') {
        return '';
    }
    $ts = strtotime($t);
    return $ts !== false ? date('Y-m-d H:i:s', $ts) : $t;
}

/**
 * 把原始告警行整理成 records（事件明细）并做安全过滤。
 *
 * 直接跳过保留地址、self.txt 白名单、本机当前访问者 IP 以及被上述网段
 * 覆盖的条目：导入的目的就是自动封禁，把这些 IP 放进待封列表只会产生
 * 「导入了却没封」的假象或自锁风险。
 */
function xzs_ci_prepare(array $rawEvents): array
{
    $records = [];
    $skippedReserved = 0;
    $skippedInvalid = 0;
    $skippedSelf = 0;
    $seenSelf = [];
    foreach (xzs_self_ips() as $s) {
        $seenSelf[$s] = true;
    }
    $me = xzs_client_ip();
    if ($me !== '') {
        $n = xzs_norm_cidr($me);
        if ($n !== null) {
            $seenSelf[$n] = true;
        }
    }

    foreach ($rawEvents as $ev) {
        $rawIp = trim((string) ($ev['ip'] ?? ''));
        if ($rawIp === '') {
            $skippedInvalid++;
            continue;
        }
        $norm = xzs_norm_cidr($rawIp);
        if ($norm === null || !xzs_valid_ip($norm)) {
            $skippedInvalid++;
            continue;
        }
        if (xzs_is_reserved($norm)) {
            $skippedReserved++;
            continue;
        }
        $selfHit = false;
        foreach ($seenSelf as $sc => $_) {
            if (xzs_ip_covered($norm, [$sc => true]) || xzs_ip_covered($sc, [$norm => true])) {
                $selfHit = true;
                break;
            }
        }
        if ($selfHit) {
            $skippedSelf++;
            continue;
        }

        // 单地址去掉 /32、/128（与 cloud.py 一致）
        $ip = preg_replace('#/(32|128)$#', '', $norm);
        $port = trim((string) ($ev['port'] ?? ''));
        $vuln = trim((string) ($ev['vuln'] ?? ''));
        $time = xzs_ci_norm_time((string) ($ev['time'] ?? ''));
        $cnt  = (int) ($ev['count'] ?? 0);
        if ($cnt <= 0) {
            $cnt = 1;
        }

        $fp = substr(sha1($ip . '|' . $port . '|' . $vuln . '|' . $time), 0, 16);
        $records[$fp] = [
            'fp'       => $fp,
            'ip'       => $ip,
            'port'     => $port,
            'vuln'     => $vuln,
            'time'     => $time,
            'count'    => $cnt,
            'location' => trim((string) ($ev['location'] ?? '')),
            'type'     => trim((string) ($ev['type'] ?? '')),
        ];
    }

    $list = array_values($records);
    return [
        'records'          => $list,
        'skipped_reserved' => $skippedReserved,
        'skipped_invalid'  => $skippedInvalid,
        'skipped_self'     => $skippedSelf,
    ];
}

/** 把 records 聚合成 events 投影（与 cloud.py merge 的聚合规则一致） */
function xzs_ci_project_events(array $records): array
{
    $byIp = [];
    foreach ($records as $r) {
        if (!is_array($r)) {
            continue;
        }
        $ip = trim((string) ($r['ip'] ?? ''));
        if ($ip === '') {
            continue;
        }
        if (!isset($byIp[$ip])) {
            $byIp[$ip] = [
                'ip' => $ip, 'count' => 0, 'first' => '', 'last' => '',
                'ports' => [], 'vulns' => [], 'location' => '', 'type' => '',
                'source' => 'web',
            ];
        }
        $e = &$byIp[$ip];
        $e['count'] += (int) ($r['count'] ?? 0);
        $tm = (string) ($r['time'] ?? '');
        if ($tm !== '') {
            if ($e['first'] === '' || $tm < $e['first']) {
                $e['first'] = $tm;
            }
            if ($e['last'] === '' || $tm > $e['last']) {
                $e['last'] = $tm;
            }
        }
        $p = trim((string) ($r['port'] ?? ''));
        if ($p !== '') {
            $e['ports'][] = $p;
        }
        $v = trim((string) ($r['vuln'] ?? ''));
        if ($v !== '') {
            $e['vulns'][] = $v;
        }
        if ($e['location'] === '' && !empty($r['location'])) {
            $e['location'] = (string) $r['location'];
        }
        if ($e['type'] === '' && !empty($r['type'])) {
            $e['type'] = (string) $r['type'];
        }
        unset($e);
    }
    foreach ($byIp as &$e) {
        $e['ports'] = array_values(array_unique($e['ports']));
        $e['vulns'] = array_values(array_unique($e['vulns']));
        sort($e['ports']);
        sort($e['vulns']);
    }
    unset($e);
    $events = array_values($byIp);
    usort($events, function ($a, $b) {
        return ($b['count'] <=> $a['count']) ?: strcmp($a['ip'], $b['ip']);
    });
    return $events;
}

/** 写 web-cloud.json（就地覆盖 + LOCK_EX，保留 www 属主，兼容目录不可写的 www） */
function xzs_ci_write_web(array $newRecords, string $batchLabel): array
{
    $path = xzs_path('web-cloud.json');
    $old = xzs_read_json('web-cloud.json');

    $cloud = xzs_read_json('cloud.json');
    $keepDays = (int) ($cloud['keep_days'] ?? 0);
    if ($keepDays <= 0) {
        $keepDays = (int) ($old['keep_days'] ?? 30);
    }
    if ($keepDays <= 0) {
        $keepDays = 30;
    }

    $byFp = [];
    foreach ((array) ($old['records'] ?? []) as $r) {
        if (is_array($r) && !empty($r['fp'])) {
            $byFp[(string) $r['fp']] = $r;
        }
    }
    $addedIps = [];
    foreach ($newRecords as $r) {
        $byFp[$r['fp']] = $r;
        $addedIps[$r['ip']] = true;
    }

    // 过期淘汰（无时间的保留）
    $cutoff = time() - $keepDays * 86400;
    foreach ($byFp as $fp => $r) {
        $ts = !empty($r['time']) ? strtotime((string) $r['time']) : false;
        if ($ts !== false && $ts < $cutoff) {
            unset($byFp[$fp]);
        }
    }

    $records = array_values($byFp);
    $events = xzs_ci_project_events($records);

    $batches = isset($old['batches']) && is_array($old['batches']) ? $old['batches'] : [];
    $batches[] = [
        'at'    => current_time('mysql'),
        'label' => mb_substr($batchLabel, 0, 80),
        'ips'   => count($addedIps),
        'rows'  => count($newRecords),
    ];
    $batches = array_slice($batches, -20);

    $payload = [
        'schema'        => 2,
        'updated_at'    => time(),
        'updated_human' => current_time('mysql'),
        'source'        => 'web-import',
        'keep_days'     => $keepDays,
        'records'       => $records,
        'events'        => $events,
        'batches'       => $batches,
    ];
    $json = wp_json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($json === false) {
        return ['ok' => false, 'msg' => 'JSON 编码失败'];
    }

    // 若文件尚未由 install.sh 预创建，尝试直接写入一次（目录可写时有效）
    $ok = @file_put_contents($path, $json . "\n", LOCK_EX);
    if ($ok === false) {
        return ['ok' => false, 'msg' => '写入 web-cloud.json 失败：请确认已运行新版 bin/install.sh 创建 www 可写的暂存文件'];
    }
    @chmod($path, 0644);
    return [
        'ok'        => true,
        'ips'       => count($events),
        'batch_ips' => count($addedIps),
        'batch_rows'=> count($newRecords),
    ];
}

/** 根据文件名/内容识别格式并导入到 web-cloud.json，返回导入统计 */
function xzs_ci_import_file(string $tmpPath, string $origName): array
{
    if (!is_readable($tmpPath)) {
        return ['ok' => false, 'msg' => '临时文件不可读'];
    }
    $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
    $magic = (string) @file_get_contents($tmpPath, false, null, 0, 4);
    if ($magic === "PK\x03\x04") {
        $ext = 'xlsx';
    }

    try {
        if ($ext === 'xlsx' || $ext === 'xlsm') {
            $rows = xzs_ci_read_xlsx($tmpPath);
            $raw = xzs_ci_map_rows($rows);
        } elseif ($ext === 'csv') {
            $raw = xzs_ci_map_rows(xzs_ci_read_csv($tmpPath));
        } else {
            $raw = xzs_ci_map_rows(xzs_ci_read_txt($tmpPath));
        }
    } catch (Throwable $e) {
        return ['ok' => false, 'msg' => '解析失败：' . $e->getMessage()];
    }

    if (!$raw) {
        return ['ok' => false, 'msg' => '文件里没解析到攻击记录或 IP（支持腾讯云控制台导出的 xlsx / csv / txt）'];
    }

    $prep = xzs_ci_prepare($raw);
    if (!$prep['records']) {
        return [
            'ok'  => false,
            'msg' => sprintf(
                '解析到 %d 行，但没有可封禁的公网 IP（跳过保留/内网地址 %d、自身白名单 %d、格式异常 %d）',
                count($raw),
                $prep['skipped_reserved'],
                $prep['skipped_self'],
                $prep['skipped_invalid']
            ),
        ];
    }

    $label = $origName !== '' ? $origName : '网页导入';
    $w = xzs_ci_write_web($prep['records'], $label);
    if (!$w['ok']) {
        return $w;
    }

    $web = xzs_read_json('web-cloud.json');
    $events = xzs_ci_project_events((array) ($web['records'] ?? []));
    return [
        'ok'               => true,
        'raw_rows'         => count($raw),
        'batch_rows'       => $prep['batch_rows'] ?? count($prep['records']),
        'batch_ips'        => count(array_unique(array_column($prep['records'], 'ip'))),
        'total_ips'        => count($events),
        'skipped_reserved' => $prep['skipped_reserved'],
        'skipped_self'     => $prep['skipped_self'],
        'skipped_invalid'  => $prep['skipped_invalid'],
        'msg'              => sprintf('已导入 %d 个攻击来源 IP（%d 条事件）', $w['batch_ips'], $w['batch_rows']),
    ];
}

/**
 * 从下载链接导入（粘贴腾讯云控制台导出任务的下载 URL）。
 *
 * SSRF 防护：只允许 http/https、禁止解析到内网/回环/保留 IP 的主机，
 * 限制重定向次数与响应体大小，下载到 /tmp 临时文件后复用文件导入逻辑。
 */
function xzs_ci_import_url(string $url): array
{
    $url = trim($url);
    if ($url === '') {
        return ['ok' => false, 'msg' => '请粘贴下载链接'];
    }
    $parts = wp_parse_url($url);
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    $host = (string) ($parts['host'] ?? '');
    if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
        return ['ok' => false, 'msg' => '链接必须是 http:// 或 https:// 开头的有效地址'];
    }

    // 校验所有解析出的 IP 都是公网地址（防指向 127.0.0.1 / 内网元数据服务）
    $ips = [];
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips[] = $host;
    } else {
        $v4 = gethostbynamel($host) ?: [];
        foreach ($v4 as $ip) {
            $ips[] = $ip;
        }
    }
    if (!$ips) {
        return ['ok' => false, 'msg' => '域名无法解析：' . $host];
    }
    foreach ($ips as $ip) {
        if (xzs_is_reserved($ip) || !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return ['ok' => false, 'msg' => '出于内网安全考虑，不支持指向本机或内网地址的链接（请用腾讯云导出文件提供的公网 https 下载地址）'];
        }
    }

    if (!function_exists('wp_remote_get')) {
        require_once ABSPATH . 'wp-includes/http.php';
    }
    $resp = wp_remote_get($url, [
        'timeout'             => 40,
        'redirection'         => 4,
        'limit_response_size' => 20 * 1024 * 1024,
        'user-agent'          => 'XZ-Sentinel/' . XZS_VERSION . '; ' . home_url('/'),
    ]);
    if (is_wp_error($resp)) {
        return ['ok' => false, 'msg' => '下载失败：' . $resp->get_error_message()];
    }
    $code = (int) wp_remote_retrieve_response_code($resp);
    if ($code < 200 || $code >= 300) {
        $body = (string) wp_remote_retrieve_body($resp);
        $hint = mb_substr(trim(strip_tags($body)), 0, 120);
        return ['ok' => false, 'msg' => '下载链接返回 HTTP ' . $code . ($hint !== '' ? '：' . $hint : '（腾讯云 COS 链接过期时请重新点导出获取新链接）')];
    }

    $body = (string) wp_remote_retrieve_body($resp);
    if ($body === '') {
        return ['ok' => false, 'msg' => '下载到的文件为空（链接可能已失效）'];
    }

    $path = wp_parse_url($url, PHP_URL_PATH);
    $ext = strtolower(pathinfo((string) $path, PATHINFO_EXTENSION));
    if (!in_array($ext, ['xlsx', 'xlsm', 'csv', 'txt'], true)) {
        if (substr($body, 0, 4) === "PK\x03\x04") {
            $ext = 'xlsx';
        } elseif (stripos($body, ',') !== false && substr_count($body, "\n") > 1) {
            $ext = 'csv';
        } else {
            $ext = 'txt';
        }
    }

    $tmp = tempnam(sys_get_temp_dir(), 'xzs-imp-');
    if ($tmp === false) {
        return ['ok' => false, 'msg' => '无法在 /tmp 创建临时文件'];
    }
    $tmpFile = $tmp . '.' . $ext;
    @unlink($tmp);
    file_put_contents($tmpFile, $body, LOCK_EX);
    try {
        $r = xzs_ci_import_file($tmpFile, '链接导入.' . $ext);
    } finally {
        @unlink($tmpFile);
    }
    return $r;
}
