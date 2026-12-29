/* 用轻量 DOM 桩直接执行真实的 assets/admin.js，验证黑名单与腾讯云表格分页及筛选联动。
 * 运行：node tests/test_pager.js
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

function makeEl(tag) {
    const attrs = {};
    const listeners = {};
    const el = {
        tagName: String(tag).toUpperCase(),
        nodeName: String(tag).toUpperCase(),
        style: {},
        children: [],
        firstChild: null,
        disabled: false,
        value: '',
        _text: '',
        className: '',
        classList: {
            contains: (c) => String(el.className).split(/\s+/).includes(c),
            add: (c) => { el.className = (el.className + ' ' + c).trim(); },
            remove: (c) => { el.className = el.className.split(/\s+/).filter((x) => x !== c).join(' '); }
        },
        setAttribute(k, v) { attrs[k] = String(v); if (k === 'class') el.className = String(v); },
        getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
        appendChild(c) { el.children.push(c); el.firstChild = el.children[0] || null; return c; },
        removeChild(c) { el.children = el.children.filter((x) => x !== c); el.firstChild = el.children[0] || null; return c; },
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        dispatch(type, ev) {
            const e = Object.assign({ type, target: el }, ev || {});
            (listeners[type] || []).forEach((fn) => fn(e));
            return e;
        },
        set innerHTML(html) { el.children = []; el._text = html; },
        get innerHTML() { return el._text; },
        set textContent(t) { el._text = String(t); el.children = []; },
        get textContent() { return el._text; }
    };
    return el;
}

function makeDocument() {
    const ids = {};
    const doc = {
        readyState: 'complete',
        createElement: makeEl,
        createElementNS: (ns, tag) => makeEl(tag),
        createTextNode: (t) => { const n = makeEl('#text'); n.textContent = t; return n; },
        getElementById: (id) => ids[id] || null,
        addEventListener: () => {},
        querySelectorAll: (sel) => {
            if (sel.indexOf('#xzs-ban-tbody') === 0) {
                return ids['xzs-ban-tbody'].children.filter((tr) => {
                    if (!tr.getAttribute('data-source')) return false;
                    return sel.indexOf('tr[') >= 0;
                });
            }
            if (sel.indexOf('#xzs-cloud-tbody') === 0) {
                return ids['xzs-cloud-tbody'].children.filter((tr) => tr.getAttribute('data-pageable'));
            }
            if (sel === 'input[name="xzs-scope"]:checked') return [];
            return [];
        },
        querySelector: () => null
    };
    return { doc, ids };
}

const { doc, ids } = makeDocument();
['xzs-ban-tbody', 'xzs-cloud-tbody', 'xzs-ban-pager', 'xzs-cloud-pager',
 'xzs-filter-source', 'xzs-filter-ip', 'xzs-filter-count'].forEach((id) => {
    ids[id] = makeEl('div');
});

ids['xzs-filter-source'].value = '';
ids['xzs-filter-ip'].value = '';

// 构造 153 条黑名单（20 条 admin，其余 cloud），124 条腾讯云告警
for (let i = 1; i <= 153; i++) {
    const tr = makeEl('tr');
    tr.setAttribute('data-source', i <= 20 ? 'admin' : 'cloud');
    tr.setAttribute('data-ip', '10.0.0.' + i);
    ids['xzs-ban-tbody'].appendChild(tr);
}
for (let i = 1; i <= 124; i++) {
    const tr = makeEl('tr');
    tr.setAttribute('data-pageable', '1');
    tr.setAttribute('data-test-idx', String(i));
    ids['xzs-cloud-tbody'].appendChild(tr);
}

const visible = (tb) => tb.children.filter((tr) => tr.getAttribute('data-source') || tr.getAttribute('data-pageable'))
    .filter((tr) => tr.style.display !== 'none')
    .map((tr) => tr.getAttribute('data-ip') || tr.getAttribute('data-test-idx'));

let failed = 0;
function ok(cond, name) {
    if (cond) { console.log('ok - ' + name); } else { console.error('FAIL - ' + name); failed++; }
}

function clickPagerBtn(pager, labelOrPage) {
    // 找分页按钮（data-page）
    const walk = (node) => {
        let found = null;
        for (const c of node.children || []) {
            if (c.tagName === 'BUTTON') {
                const dp = c.getAttribute('data-page');
                if (labelOrPage === 'current' && c.classList.contains('current')) return c;
                if (String(labelOrPage) === String(c.textContent) || String(labelOrPage) === String(dp)) return c;
            }
            found = found || walk(c);
        }
        return found;
    };
    const btn = walk(pager);
    if (!btn) throw new Error('未找到分页按钮: ' + labelOrPage);
    pager.dispatch('click', { target: btn });
}

function findSizeSelect(node) {
    if (node.tagName === 'SELECT') return node;
    for (const c of node.children || []) {
        const r = findSizeSelect(c);
        if (r) return r;
    }
    return null;
}

const ctx = vm.createContext({
    window: { XZS_DATA: {}, addEventListener: () => {}, confirm: () => true },
    document: doc,
    setTimeout: () => {},
    clearTimeout: () => {}
});
const code = fs.readFileSync(path.join(__dirname, '..', 'assets', 'admin.js'), 'utf8');
vm.runInContext(code, ctx);

const banVis = () => visible(ids['xzs-ban-tbody']);
const cloudVis = () => visible(ids['xzs-cloud-tbody']);

ok(banVis().length === 20 && banVis()[0] === '10.0.0.1' && banVis()[19] === '10.0.0.20', '黑名单首屏只显示第 1–20 条');
ok(cloudVis().length === 20 && cloudVis()[0] === '1', '腾讯云表格首屏只显示第 1–20 条');

clickPagerBtn(ids['xzs-ban-pager'], '下一页');
ok(banVis().length === 20 && banVis()[0] === '10.0.0.21', '黑名单点「下一页」切到第 21–40 条');

clickPagerBtn(ids['xzs-ban-pager'], 5);
ok(banVis()[0] === '10.0.0.81' && banVis().length === 20, '黑名单点页码 5 切到第 81–100 条');

clickPagerBtn(ids['xzs-ban-pager'], '上一页');
ok(banVis()[0] === '10.0.0.61', '黑名单点「上一页」返回第 61 条起');

// 黑名单筛选为 admin（共 20 条），分页栏应收缩为 1 页
ids['xzs-filter-source'].value = 'admin';
ids['xzs-filter-source'].dispatch('change');
ok(banVis().length === 20 && banVis().every((ip) => parseInt(ip.split('.')[3], 10) <= 20), '筛选「后台录入」后只显示 20 条 admin 数据');
ok(ids['xzs-filter-count'].textContent.indexOf('20') !== -1, '筛选计数提示更新');

// 切每页 50 条
ids['xzs-filter-source'].value = '';
ids['xzs-filter-source'].dispatch('change');
const sel = findSizeSelect(ids['xzs-ban-pager']);
sel.value = '50';
sel.dispatch('change');
ok(banVis().length === 50 && banVis()[0] === '10.0.0.1', '每页条数切到 50 后显示 1–50 并重置到第 1 页');

// 翻黑名单不影响腾讯云表格页码
clickPagerBtn(ids['xzs-cloud-pager'], 2);
ok(cloudVis()[0] === '21', '腾讯云表格独立翻到第 2 页（21–40）');

// IP 片段搜索
ids['xzs-filter-ip'].value = '10.0.0.153';
ids['xzs-filter-ip'].dispatch('input');
ok(banVis().length === 1 && banVis()[0] === '10.0.0.153', 'IP 片段搜索精确显示匹配项');

if (failed) {
    console.error('\n' + failed + ' 个断言失败');
    process.exit(1);
}
console.log('\n分页测试全部通过');
