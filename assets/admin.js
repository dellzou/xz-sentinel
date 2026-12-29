/* global window, document, fetch, FormData */
(function () {
    'use strict';

    var D = window.XZS_DATA || {};
    var NS = 'http://www.w3.org/2000/svg';

    function el(tag, attrs) {
        var n = document.createElementNS(NS, tag);
        for (var k in attrs) {
            if (Object.prototype.hasOwnProperty.call(attrs, k)) {
                n.setAttribute(k, attrs[k]);
            }
        }
        return n;
    }

    function clear(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    /**
     * 柱状图。data: [{label, value}]
     */
    function bars(host, data, opt) {
        if (!host) {
            return;
        }
        opt = opt || {};
        clear(host);
        if (!data.length) {
            host.innerHTML = '<div class="xzs-empty">暂无数据</div>';
            return;
        }

        var W = host.clientWidth || 560;
        var H = opt.height || 190;
        var P = { t: 12, r: 8, b: 30, l: 42 };
        var iw = W - P.l - P.r;
        var ih = H - P.t - P.b;

        var max = 1;
        data.forEach(function (d) { max = Math.max(max, d.value); });

        var svg = el('svg', { width: W, height: H, viewBox: '0 0 ' + W + ' ' + H });

        // y 轴刻度：0 / 中 / 最大
        [0, 0.5, 1].forEach(function (f) {
            var y = P.t + ih * (1 - f);
            svg.appendChild(el('line', {
                x1: P.l, y1: y, x2: W - P.r, y2: y,
                stroke: '#e5e7eb', 'stroke-width': 1
            }));
            var t = el('text', {
                x: P.l - 6, y: y + 4, 'text-anchor': 'end',
                'font-size': 10, fill: '#8c8f94'
            });
            t.textContent = Math.round(max * f).toLocaleString();
            svg.appendChild(t);
        });

        var n = data.length;
        var slot = iw / n;
        var bw = Math.max(6, Math.min(42, slot * 0.62));

        data.forEach(function (d, i) {
            var h = max > 0 ? (d.value / max) * ih : 0;
            var x = P.l + slot * i + (slot - bw) / 2;
            var y = P.t + ih - h;

            var rect = el('rect', {
                x: x, y: y, width: bw, height: Math.max(h, 1),
                rx: 2,
                fill: d.value > 0 ? (opt.color || '#2271b1') : '#dcdcde'
            });
            var title = el('title');
            title.textContent = d.label + '：' + d.value;
            rect.appendChild(title);
            svg.appendChild(rect);

            if (n <= 12 || (opt.labels && d.label !== '')) {
                var lbl = el('text', {
                    x: x + bw / 2, y: H - 10, 'text-anchor': 'middle',
                    'font-size': 10, fill: '#646970'
                });
                lbl.textContent = d.label;
                svg.appendChild(lbl);
            }
        });

        host.appendChild(svg);
    }

    function renderTrend() {
        var t = (D.trend || []).map(function (d) {
            return { label: String(d.date).slice(5), value: d.attacks | 0 };
        });
        bars(document.getElementById('xzs-trend'), t, { height: 200 });
    }

    function renderHours() {
        var h = ((D.today || {}).hours) || [];
        var data = [];
        for (var i = 0; i < 24; i++) {
            // 24 根柱子时只给 0/6/12/18 画刻度，否则标签会糊成一片
            data.push({
                label: (i % 3 === 0) ? String(i) : '',
                value: h[i] | 0
            });
        }
        // labels:true 让上面那句"n<=12 才画"对 24 根柱子也生效
        bars(document.getElementById('xzs-hours'), data, { height: 200, labels: true });
    }

    function renderCats() {
        var host = document.getElementById('xzs-cats');
        if (!host) {
            return;
        }
        var cats = (D.today || {}).cats || {};
        var labels = D.cats || {};
        var keys = Object.keys(labels);
        var total = keys.reduce(function (s, k) { return s + (cats[k] | 0); }, 0);

        clear(host);
        if (!total) {
            host.innerHTML = '<div class="xzs-empty">今日暂无攻击记录</div>';
            return;
        }
        keys.forEach(function (k) {
            var v = cats[k] | 0;
            var pct = Math.round((v / total) * 100);
            var row = document.createElement('div');
            row.className = 'xzs-cat-row';
            row.innerHTML =
                '<span class="xzs-cat-name">' + labels[k] + '</span>' +
                '<span class="xzs-cat-bar"><i style="width:' + pct + '%"></i></span>' +
                '<span class="xzs-cat-num">' + v + '</span>';
            host.appendChild(row);
        });
    }

    /**
     * 响应状态码分布。4xx/5xx 用暖色条，其余用中性色。
     * 这一栏回答的是"限流/拦截有没有在起作用"——429/503 是 limit_req 打出来的。
     */
    function renderStatus() {
        var host = document.getElementById('xzs-status');
        if (!host) {
            return;
        }
        var st = (D.today || {}).status || {};
        var keys = Object.keys(st).sort(function (a, b) { return st[b] - st[a]; });
        var total = keys.reduce(function (s, k) { return s + (st[k] | 0); }, 0);

        clear(host);
        if (!total) {
            host.innerHTML = '<div class="xzs-empty">暂无数据</div>';
            return;
        }
        keys.forEach(function (k) {
            var v = st[k] | 0;
            var pct = Math.round((v / total) * 100);
            var bad = /^(4|5)/.test(k);
            var row = document.createElement('div');
            row.className = 'xzs-cat-row' + (bad ? ' xzs-cat-warn' : '');
            row.innerHTML =
                '<span class="xzs-cat-name">' + k + '</span>' +
                '<span class="xzs-cat-bar"><i style="width:' + pct + '%"></i></span>' +
                '<span class="xzs-cat-num">' + v.toLocaleString() + '</span>';
            host.appendChild(row);
        });
    }

    function msg(text, ok) {
        var m = document.getElementById('xzs-msg');
        if (!m) {
            return;
        }
        m.textContent = text;
        m.className = 'xzs-msg ' + (ok ? 'ok' : 'err');
        setTimeout(function () { m.textContent = ''; }, 4000);
    }

    function post(action, ip, reason, confirmed) {
        var fd = new FormData();
        fd.append('action', action);
        fd.append('nonce', D.nonce);
        fd.append('ip', ip);
        if (reason) {
            fd.append('reason', reason);
        }
        if (confirmed) {
            fd.append('confirm', '1');
        }
        return fetch(D.ajax, { method: 'POST', body: fd, credentials: 'same-origin' })
            .then(function (r) { return r.json(); });
    }

    /**
     * 封禁，带自锁二次确认。
     *
     * 服务端发现"会封到你自己"时会回 need_confirm，这里弹框问一次，
     * 确认后带 confirm=1 重发。管理员确实想封自己也是合法的，不拦。
     */
    function ban(ip, reason, onDone) {
        post('xzs_add_ban', ip, reason, false).then(function (r) {
            var d = r.data || {};

            // 需要二次确认：问一句，确认后带 confirm=1 重发。
            // 这里必须 return，否则会掉到下面的通用分支重复处理。
            if (!r.success && d.need_confirm) {
                var tip = (d.msg || '这条封禁可能影响你自己。') + '\n\n确定仍要封禁 ' + ip + ' 吗？';
                if (!window.confirm(tip)) {
                    if (onDone) { onDone(false); }
                    msg('已取消', false);
                    return;
                }
                return post('xzs_add_ban', ip, reason, true).then(function (r2) {
                    var d2 = r2.data || {};
                    var text = d2.msg || (r2.success ? '已封禁' : '失败');
                    if (r2.success && d2.warning) {
                        text += '（注意：这可能包含你自己的 IP）';
                    }
                    msg(text, r2.success);
                    if (r2.success) {
                        if (onDone) { onDone(true); }
                        setTimeout(function () { location.reload(); }, 1500);
                    } else if (onDone) {
                        onDone(false);
                    }
                });
            }

            msg(d.msg || (r.success ? '已封禁' : '失败'), r.success);
            if (r.success) {
                if (onDone) { onDone(true); }
                setTimeout(function () { location.reload(); }, 700);
            } else if (onDone) {
                onDone(false);
            }
        }).catch(function () {
            if (onDone) { onDone(false); }
            msg('请求失败', false);
        });
    }

    function bind() {
        var addBtn = document.getElementById('xzs-add');
        if (addBtn) {
            addBtn.addEventListener('click', function () {
                var ip = (document.getElementById('xzs-ip') || {}).value || '';
                var reason = (document.getElementById('xzs-reason') || {}).value || '';
                if (!ip.trim()) {
                    msg('请填写 IP', false);
                    return;
                }
                addBtn.disabled = true;
                ban(ip.trim(), reason.trim(), function () { addBtn.disabled = false; });
            });
        }

        document.addEventListener('click', function (e) {
            var t = e.target;
            if (!t || !t.classList) {
                return;
            }
            if (t.classList.contains('xzs-ban')) {
                var ip = t.getAttribute('data-ip');
                var reason = t.getAttribute('data-reason') || '手工封禁';
                t.disabled = true;
                ban(ip, reason, function () { t.disabled = false; });
            } else if (t.classList.contains('xzs-unban')) {
                if (!window.confirm('确认解除 ' + t.getAttribute('data-ip') + '？')) {
                    return;
                }
                t.disabled = true;
                post('xzs_remove_ban', t.getAttribute('data-ip'), '').then(function (r) {
                    t.disabled = false;
                    var d = r.data || {};
                    msg(d.msg || (r.success ? '已解除' : '失败'), r.success);
                    if (r.success) {
                        setTimeout(function () { location.reload(); }, 700);
                    }
                });
            }
        });

        // 后台回车提交
        var ipInput = document.getElementById('xzs-ip');
        if (ipInput) {
            ipInput.addEventListener('keydown', function (e) {
                if (e.key === 'Enter' && addBtn) {
                    addBtn.click();
                }
            });
        }

        // ---- 腾讯云告警导入（上传文件 / 下载链接） ----
        function importDone(r) {
            var box = document.getElementById('xzs-import-result');
            var d = r.data || {};
            var text = d.msg || (r.success ? '导入成功' : '导入失败');
            if (box) {
                box.style.display = 'block';
                box.className = 'xzs-import-result ' + (r.success ? 'ok' : 'err');
                var skipBits = [];
                if (d.skipped_reserved) { skipBits.push('跳过保留/内网地址 ' + d.skipped_reserved + ' 条'); }
                if (d.skipped_self) { skipBits.push('跳过自身白名单/当前访问 IP ' + d.skipped_self + ' 条'); }
                if (d.skipped_invalid) { skipBits.push('跳过格式异常 ' + d.skipped_invalid + ' 条'); }
                box.textContent = text + (skipBits.length ? '（' + skipBits.join('；') + '）' : '');
                if (r.success) {
                    var tip = document.createElement('div');
                    tip.className = 'xzs-hint';
                    tip.textContent = '正在全端口下发封禁，约 2 秒后自动刷新页面…';
                    box.appendChild(tip);
                }
            } else {
                msg(text, r.success);
            }
            if (r.success) {
                setTimeout(function () { location.reload(); }, 2200);
            }
        }

        var upBtn = document.getElementById('xzs-import-upload');
        if (upBtn) {
            upBtn.addEventListener('click', function () {
                var fi = document.getElementById('xzs-import-file');
                if (!fi || !fi.files || !fi.files.length) {
                    msg('请先选择要上传的导出文件（xlsx / csv / txt）', false);
                    return;
                }
                upBtn.disabled = true;
                upBtn.textContent = '正在上传解析…';
                var fd = new FormData();
                fd.append('action', 'xzs_import_cloud_file');
                fd.append('nonce', D.nonce);
                fd.append('file', fi.files[0]);
                fetch(D.ajax, { method: 'POST', body: fd, credentials: 'same-origin' })
                    .then(function (r) { return r.json(); })
                    .then(function (r) {
                        importDone(r);
                        if (!r.success) {
                            upBtn.disabled = false;
                            upBtn.textContent = '上传并自动封禁';
                        }
                    })
                    .catch(function () {
                        upBtn.disabled = false;
                        upBtn.textContent = '上传并自动封禁';
                        msg('上传请求失败', false);
                    });
            });
        }

        var linkBtn = document.getElementById('xzs-import-link');
        if (linkBtn) {
            linkBtn.addEventListener('click', function () {
                var u = ((document.getElementById('xzs-import-url') || {}).value || '').trim();
                if (!u) {
                    msg('请先粘贴下载链接', false);
                    return;
                }
                linkBtn.disabled = true;
                linkBtn.textContent = '正在下载导入…';
                var fd = new FormData();
                fd.append('action', 'xzs_import_cloud_url');
                fd.append('nonce', D.nonce);
                fd.append('url', u);
                fetch(D.ajax, { method: 'POST', body: fd, credentials: 'same-origin' })
                    .then(function (r) { return r.json(); })
                    .then(function (r) {
                        importDone(r);
                        linkBtn.disabled = false;
                        linkBtn.textContent = '从链接导入';
                    })
                    .catch(function () {
                        linkBtn.disabled = false;
                        linkBtn.textContent = '从链接导入';
                        msg('导入请求失败', false);
                    });
            });
        }

        // ---- 封禁范围与立即下发 ----
        var scopeBtn = document.getElementById('xzs-scope-save');
        if (scopeBtn) {
            scopeBtn.addEventListener('click', function () {
                var checked = document.querySelector('input[name="xzs-scope"]:checked');
                var scope = checked ? checked.value : 'all';
                scopeBtn.disabled = true;
                var fd = new FormData();
                fd.append('action', 'xzs_save_policy');
                fd.append('nonce', D.nonce);
                fd.append('scope', scope);
                fetch(D.ajax, { method: 'POST', body: fd, credentials: 'same-origin' })
                    .then(function (r) { return r.json(); })
                    .then(function (r) {
                        var d = r.data || {};
                        msg(d.msg || (r.success ? '已保存' : '保存失败'), r.success);
                        if (r.success) {
                            setTimeout(function () { location.reload(); }, 1800);
                        } else {
                            scopeBtn.disabled = false;
                        }
                    });
            });
        }

        var kickBtn = document.getElementById('xzs-kick');
        if (kickBtn) {
            kickBtn.addEventListener('click', function () {
                kickBtn.disabled = true;
                var fd = new FormData();
                fd.append('action', 'xzs_kick_export');
                fd.append('nonce', D.nonce);
                fetch(D.ajax, { method: 'POST', body: fd, credentials: 'same-origin' })
                    .then(function (r) { return r.json(); })
                    .then(function () {
                        msg('已触发立即下发，几秒后刷新查看状态', true);
                        setTimeout(function () { location.reload(); }, 2000);
                    });
            });
        }

        // ---- 表格分页（黑名单 / 腾讯云检测到的攻击） ----
        var banPager = setupPager({
            tbodyId: 'xzs-ban-tbody',
            pagerId: 'xzs-ban-pager',
            rowSelector: '#xzs-ban-tbody tr[data-source]',
            size: 20
        });
        setupPager({
            tbodyId: 'xzs-cloud-tbody',
            pagerId: 'xzs-cloud-pager',
            rowSelector: '#xzs-cloud-tbody tr[data-pageable]',
            size: 20
        });

        // ---- 黑名单来源筛选与 IP 搜索（与分页联动） ----
        var srcSel = document.getElementById('xzs-filter-source');
        var ipFilter = document.getElementById('xzs-filter-ip');
        var filterCount = document.getElementById('xzs-filter-count');
        function applyFilter() {
            var src = srcSel ? srcSel.value : '';
            var q = ipFilter ? ipFilter.value.trim() : '';
            var rows = document.querySelectorAll('#xzs-ban-tbody tr[data-source]');
            var matched = 0;
            Array.prototype.forEach.call(rows, function (tr) {
                var okSrc = !src || tr.getAttribute('data-source') === src;
                var okIp = !q || (tr.getAttribute('data-ip') || '').indexOf(q) !== -1;
                var pass = okSrc && okIp;
                tr.setAttribute('data-filter-pass', pass ? '1' : '0');
                if (pass) { matched++; }
            });
            if (filterCount) {
                filterCount.textContent = (src || q) ? ('筛选命中 ' + matched + ' / 共 ' + rows.length + ' 条') : '';
            }
            if (banPager) {
                banPager.refresh(true);
            }
        }
        if (srcSel) { srcSel.addEventListener('change', applyFilter); }
        if (ipFilter) { ipFilter.addEventListener('input', applyFilter); }
        applyFilter();
    }

    /**
     * 前端分页器：表格数据留在 DOM 里，只切当前页的行，翻页不刷新页面。
     * 需要页面级筛选时用 data-filter-pass="0" 标记被过滤掉的行。
     */
    function setupPager(opt) {
        var pagerEl = document.getElementById(opt.pagerId);
        if (!pagerEl) { return null; }
        var page = 1;
        var size = opt.size || 20;

        function allRows() {
            return Array.prototype.slice.call(document.querySelectorAll(opt.rowSelector));
        }
        function passRows(all) {
            return all.filter(function (tr) {
                return tr.getAttribute('data-filter-pass') !== '0';
            });
        }

        // 页码序列：≤10 页全出；更多时出首尾与当前页 ±1，中间用 0 表示省略号
        function pageList(cur, total) {
            if (total <= 10) {
                var seq = [];
                for (var i = 1; i <= total; i++) { seq.push(i); }
                return seq;
            }
            var keep = { 1: true };
            keep[total] = true;
            for (var j = cur - 1; j <= cur + 1; j++) {
                if (j >= 1 && j <= total) { keep[j] = true; }
            }
            var nums = Object.keys(keep).map(Number).sort(function (a, b) { return a - b; });
            var out = [];
            for (var k = 0; k < nums.length; k++) {
                if (k > 0 && nums[k] - nums[k - 1] > 1) { out.push(0); }
                out.push(nums[k]);
            }
            return out;
        }

        function mkBtn(label, target, cls, disabled) {
            var b = document.createElement('button');
            b.type = 'button';
            b.className = 'xzs-page-btn' + (cls ? ' ' + cls : '');
            b.textContent = label;
            if (target !== null) { b.setAttribute('data-page', String(target)); }
            if (disabled) { b.disabled = true; }
            return b;
        }

        function render() {
            var all = allRows();
            var pass = passRows(all);
            var total = pass.length;
            var pages = Math.max(1, Math.ceil(total / size));
            if (page > pages) { page = pages; }
            if (page < 1) { page = 1; }

            all.forEach(function (tr) { tr.style.display = 'none'; });
            pass.slice((page - 1) * size, page * size).forEach(function (tr) {
                tr.style.display = '';
            });

            clear(pagerEl);
            if (!total) { return; }

            var info = document.createElement('span');
            info.className = 'xzs-pager-info';
            info.textContent = '共 ' + total + ' 条 · 第 ' + page + ' / ' + pages + ' 页';
            pagerEl.appendChild(info);

            var nav = document.createElement('div');
            nav.className = 'xzs-pager-nav';
            nav.appendChild(mkBtn('上一页', page - 1, '', page <= 1));
            pageList(page, pages).forEach(function (p) {
                if (p === 0) {
                    var dots = document.createElement('span');
                    dots.className = 'xzs-page-dots';
                    dots.textContent = '…';
                    nav.appendChild(dots);
                } else {
                    nav.appendChild(mkBtn(String(p), p, p === page ? 'current' : '', false));
                }
            });
            nav.appendChild(mkBtn('下一页', page + 1, '', page >= pages));
            pagerEl.appendChild(nav);

            var sizeBox = document.createElement('label');
            sizeBox.className = 'xzs-pager-size';
            sizeBox.appendChild(document.createTextNode('每页 '));
            var sel = document.createElement('select');
            [20, 50, 100].forEach(function (n) {
                var o = document.createElement('option');
                o.value = String(n);
                o.textContent = String(n) + ' 条';
                if (n === size) { o.selected = true; }
                sel.appendChild(o);
            });
            sel.addEventListener('change', function () {
                size = parseInt(sel.value, 10) || 20;
                page = 1;
                render();
            });
            sizeBox.appendChild(sel);
            pagerEl.appendChild(sizeBox);
        }

        pagerEl.addEventListener('click', function (e) {
            var t = e.target;
            if (!t || t.disabled) { return; }
            var p = t.getAttribute && t.getAttribute('data-page');
            if (!p) { return; }
            var next = parseInt(p, 10);
            if (!next || isNaN(next)) { return; }
            var pass = passRows(allRows());
            var pages = Math.max(1, Math.ceil(pass.length / size));
            if (next >= 1 && next <= pages && next !== page) {
                page = next;
                render();
            }
        });

        render();
        return { refresh: function (resetPage) { if (resetPage) { page = 1; } render(); } };
    }

    var rt;
    window.addEventListener('resize', function () {
        clearTimeout(rt);
        rt = setTimeout(function () {
            renderTrend();
            renderHours();
        }, 150);
    });

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    function init() {
        renderTrend();
        renderHours();
        renderCats();
        renderStatus();
        bind();
    }
}());
