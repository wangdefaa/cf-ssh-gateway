// 审计页筛选和导出的纯函数单元测试（public/app/audit-export.js），不需要启动网关。
// 用法：node test/unit-audit-export.mjs
import assert from 'node:assert/strict';
import {
  CHILD_PAGE_SIZE,
  EXPORT_COLUMNS,
  activeFilterCount,
  collectAuditRows,
  csvCell,
  csvLine,
  emptyFilters,
  exportFileName,
  exportRecord,
  filtersFromQuery,
  filtersToApi,
  filtersToQuery,
  hasFilters,
  localToMs,
  msToLocal,
  toCsv,
  toJsonl,
} from '../public/app/audit-export.js';

let passed = 0;
const failures = [];
async function t(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 6).join('\n    ')}`);
  }
}

/** 按 RFC 4180 解析 CSV（测试用），返回二维数组 */
function parseCsv(text, sep = ',') {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === sep) {
      row.push(cell);
      cell = '';
    } else if (c === '\r' && text[i + 1] === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
      i++;
    } else cell += c;
  }
  if (cell || row.length) rows.push([...row, cell]);
  return rows;
}

console.log('筛选条件');
await t('hash 查询串来回转换不丢东西，空值不写', () => {
  const f = { ...emptyFilters(), q: 'rm -rf', connection: 'web 1', actor: 'cli/mcp', action: 'token.', range: '7d', outcome: 'failure' };
  const qs = filtersToQuery(f);
  assert.equal(qs, 'q=rm+-rf&connection=web+1&actor=cli%2Fmcp&action=token.&range=7d&outcome=failure');
  assert.deepEqual(filtersFromQuery(new URLSearchParams(qs)), f);
  assert.equal(filtersToQuery(emptyFilters()), '');
});
await t('只有自定义范围才写 from / to；不合法的值当没有', () => {
  const f = { ...emptyFilters(), range: '24h', from: '2026-11-01T00:00', to: '2026-11-02T00:00' };
  assert.equal(filtersToQuery(f), 'range=24h');
  const c = { ...emptyFilters(), range: 'custom', from: '2026-11-01T08:30', to: '' };
  assert.equal(filtersToQuery(c), 'range=custom&from=2026-11-01T08%3A30');
  assert.deepEqual(filtersFromQuery(new URLSearchParams(filtersToQuery(c))), c);
  const bad = filtersFromQuery(new URLSearchParams('range=1y&outcome=maybe&from=x'));
  assert.equal(bad.range, '');
  assert.equal(bad.outcome, '');
  assert.equal(bad.from, '');
  // 自定义但起止都不合法或都没填：等于没选时间
  assert.equal(filtersFromQuery(new URLSearchParams('range=custom&from=yesterday')).range, '');
  assert.equal(filtersToQuery({ ...emptyFilters(), range: 'custom' }), '');
  assert.equal(activeFilterCount({ ...emptyFilters(), range: 'custom' }), 0);
  // 旧链接只带 connection
  assert.deepEqual(filtersFromQuery(new URLSearchParams('connection=web-1')), { ...emptyFilters(), connection: 'web-1' });
});
await t('关键字去掉首尾空白，最长 200 个字符', () => {
  assert.equal(filtersFromQuery(new URLSearchParams(`q=${encodeURIComponent('  ab  ')}`)).q, 'ab');
  assert.equal(filtersFromQuery(new URLSearchParams(`q=${'x'.repeat(300)}`)).q.length, 200);
});
await t('筛选计数和是否有筛选', () => {
  assert.equal(activeFilterCount(emptyFilters()), 0);
  assert.equal(hasFilters(emptyFilters()), false);
  assert.equal(hasFilters({ ...emptyFilters(), q: 'x' }), true);
  assert.equal(activeFilterCount({ ...emptyFilters(), q: 'x' }), 0);
  assert.equal(activeFilterCount({ ...emptyFilters(), connection: 'a', range: '24h', outcome: 'running' }), 3);
});
await t('换成接口参数：相对范围按 now 算，自定义结束时间包含那一分钟', () => {
  const now = 1_764_500_000_000;
  assert.deepEqual(filtersToApi(emptyFilters(), now), {});
  assert.deepEqual(filtersToApi({ ...emptyFilters(), q: 'x', actor: 'cli', range: '24h' }, now), { q: 'x', actor: 'cli', from: now - 86_400_000 });
  assert.deepEqual(filtersToApi({ ...emptyFilters(), range: '30d' }, now), { from: now - 30 * 86_400_000 });
  const from = '2026-11-01T08:30';
  const to = '2026-11-02T09:15';
  assert.deepEqual(filtersToApi({ ...emptyFilters(), range: 'custom', from, to }, now), {
    from: new Date(from).getTime(),
    to: new Date(to).getTime() + 59_999,
  });
  assert.deepEqual(filtersToApi({ ...emptyFilters(), range: 'custom', from: '', to }, now), { to: new Date(to).getTime() + 59_999 });
});
await t('本地时间和毫秒互转', () => {
  const ms = new Date('2026-03-04T05:06').getTime();
  assert.equal(msToLocal(ms), '2026-03-04T05:06');
  assert.equal(localToMs('2026-03-04T05:06'), ms);
  assert.equal(localToMs('2026-03-04 05:06'), undefined);
  assert.equal(msToLocal(NaN), '');
});

console.log('\nCSV / JSON Lines');
await t('公式注入：= + - @ 制表符 回车开头的文字前面加单引号', () => {
  for (const s of ['=1+1', '+cmd', '-2+3', '@SUM(A1)', '\tx', '\rx']) {
    assert.ok(csvCell(s).replace(/^"/, '').startsWith(`'${s[0]}`), JSON.stringify(s));
  }
  assert.equal(csvCell('=HYPERLINK("http://x")'), `"'=HYPERLINK(""http://x"")"`);
  assert.equal(csvCell('rm -rf /'), 'rm -rf /');
  // 数字不加：负数只会是数字本身
  assert.equal(csvCell(-1), '-1');
  assert.equal(csvCell(0), '0');
  assert.equal(csvCell(null), '');
  assert.equal(csvCell(undefined), '');
});
await t('带分号的格子加引号：按分号拆列的 Excel 也拆不开，后半段不会变成公式', () => {
  assert.equal(csvCell('echo a;=HYPERLINK("http://x")'), `"echo a;=HYPERLINK(""http://x"")"`);
  assert.equal(csvCell('a;b'), '"a;b"');
  const values = ['ls; rm -rf /tmp/x', 'x;=1+1', 'x;+cmd', 'plain'];
  const line = csvLine(values);
  // 按分号当分隔符解析：每个带分号的格子仍是一整格，没有哪一格以公式字符开头
  const cells = parseCsv(line, ';')[0];
  assert.ok(cells.every((c) => !/^[=+\-@]/.test(c)), JSON.stringify(cells));
  assert.deepEqual(parseCsv(line), [values]);
});
await t('引号、逗号、换行正确转义，解析回来一字不差', () => {
  const values = ['a,b', 'say "hi"', 'line1\nline2', 'cr\r\nlf', '', '中文 ✓', "it's"];
  const line = csvLine(values);
  assert.ok(line.endsWith('\r\n'));
  assert.deepEqual(parseCsv(line), [values]);
});
await t('整份 CSV：BOM、表头、每条一行，字段按列顺序', () => {
  const rows = [
    { id: 3, ts: Date.UTC(2026, 10, 30, 1, 2, 3), actor: 'cli', action: 'exec', connection: 'web-1', detail: '=cmd, "x"\nnext', outcome: 'exit=0', duration_ms: 12, parent_id: null },
    { id: 4, ts: Date.UTC(2026, 10, 30, 1, 2, 4), actor: 'admin', action: 'shell.cmd', connection: 'web-1', detail: 'ls', outcome: 'cmd', duration_ms: null, parent_id: 2 },
  ];
  const csv = toCsv(rows);
  assert.ok(csv.startsWith('\uFEFFid,time,ts,actor,action,connection,detail,outcome,duration_ms,parent_id\r\n'));
  const parsed = parseCsv(csv.slice(1));
  assert.deepEqual(parsed[0], EXPORT_COLUMNS);
  assert.deepEqual(parsed[1], ['3', '2026-11-30T01:02:03.000Z', String(rows[0].ts), 'cli', 'exec', 'web-1', `'=cmd, "x"\nnext`, 'exit=0', '12', '']);
  assert.deepEqual(parsed[2], ['4', '2026-11-30T01:02:04.000Z', String(rows[1].ts), 'admin', 'shell.cmd', 'web-1', 'ls', 'cmd', '', '2']);
  assert.equal(parsed.length, 3);
  assert.equal(toCsv([]), '\uFEFFid,time,ts,actor,action,connection,detail,outcome,duration_ms,parent_id\r\n');
});
await t('JSON Lines：每条一行，字段齐全，换行不破坏行结构', () => {
  const rows = [
    { id: 1, ts: 0, actor: 'a', action: 'exec', connection: null, detail: 'x\ny', outcome: 'ok', duration_ms: 1, commands: [], command_count: 0 },
    { id: 2, ts: 5, actor: 'b', action: 'test' },
  ];
  const text = toJsonl(rows);
  const lines = text.split('\n');
  assert.equal(lines.length, 3);
  assert.equal(lines[2], '');
  assert.deepEqual(JSON.parse(lines[0]), { ...exportRecord(rows[0]), detail: 'x\ny' });
  assert.deepEqual(Object.keys(JSON.parse(lines[0])), EXPORT_COLUMNS);
  assert.equal(JSON.parse(lines[1]).detail, null);
  assert.equal(JSON.parse(lines[0]).time, '1970-01-01T00:00:00.000Z');
});
await t('文件名带时间和扩展名', () => {
  const d = new Date(2026, 11, 1, 9, 5, 7);
  assert.equal(exportFileName('csv', d), 'cfssh-audit-20261201-090507.csv');
  assert.equal(exportFileName('jsonl', d), 'cfssh-audit-20261201-090507.jsonl');
});

console.log('\n分页拉取');
/** 造一份审计：n 条顶层记录（id 从大到小），每隔几条是终端会话，命令数各不相同 */
function fakeAudit(n, cmdsOf) {
  const top = [];
  const kids = new Map();
  let id = 1;
  const all = [];
  for (let i = 0; i < n; i++) {
    const isShell = cmdsOf(i) > 0;
    const row = { id: id++, ts: 1000 + i, actor: 'u', action: isShell ? 'shell' : 'exec', connection: 'c', detail: `r${i}`, outcome: 'ok', duration_ms: 1, parent_id: null };
    top.push(row);
    if (isShell) {
      const list = [];
      for (let k = 0; k < cmdsOf(i); k++) list.push({ id: id++, ts: 2000 + k, actor: 'u', action: 'shell.cmd', connection: 'c', detail: `cmd${k}`, outcome: 'cmd', duration_ms: null, parent_id: row.id });
      kids.set(row.id, list);
    }
    all.push(row);
  }
  const calls = { page: 0, child: 0 };
  const fetchPage = async ({ before, limit }) => {
    calls.page++;
    return top
      .filter((r) => before === undefined || r.id < before)
      .sort((a, b) => b.id - a.id)
      .slice(0, limit)
      .map((r) => {
        if (r.action !== 'shell') return { ...r };
        const list = kids.get(r.id);
        // 和网关一样：列表里只附带最近 200 条
        return { ...r, command_count: list.length, commands: list.slice(-200).map(({ id: cid, ts, detail, outcome }) => ({ id: cid, ts, detail, outcome })) };
      });
  };
  const fetchChildren = async ({ parent, after, limit }) => {
    calls.child++;
    return kids.get(parent).filter((c) => c.id > after).slice(0, limit);
  };
  return { top, kids, fetchPage, fetchChildren, calls };
}

await t('翻完所有页；会话后面紧跟它的全部命令（超过 200 条的整份取）', async () => {
  const big = CHILD_PAGE_SIZE + 37;
  const f = fakeAudit(25, (i) => (i === 3 ? 5 : i === 10 ? big : i === 17 ? 200 : 0));
  const progress = [];
  const r = await collectAuditRows({ ...f, pageSize: 10, onProgress: (p) => progress.push(p.rows) });
  assert.equal(r.truncated, false);
  assert.equal(r.cancelled, false);
  assert.equal(r.rows.length, 25 + 5 + big + 200);
  // 顶层按 id 倒序
  const tops = r.rows.filter((x) => x.parent_id === null);
  assert.deepEqual(tops.map((x) => x.id), [...f.top].sort((a, b) => b.id - a.id).map((x) => x.id));
  assert.ok(tops.every((x) => !('commands' in x) && !('command_count' in x)), '列表附带的命令字段不导出');
  // 每个会话后面紧跟它的命令，正序、不缺
  for (const [pid, list] of f.kids) {
    const at = r.rows.findIndex((x) => x.id === pid);
    const got = r.rows.slice(at + 1, at + 1 + list.length);
    assert.deepEqual(got.map((x) => x.id), list.map((x) => x.id), `会话 ${pid}`);
    assert.ok(got.every((x) => x.parent_id === pid && x.action === 'shell.cmd' && x.actor === 'u' && x.connection === 'c'));
  }
  // 只有超过 200 条的会话单独取（分两次：5000 + 37）
  assert.equal(f.calls.child, 2);
  assert.equal(f.calls.page, 3);
  // id 倒序：第一页有 200 条命令的会话，第二页有大会话，第三页有 5 条的
  assert.deepEqual(progress, [10 + 200, 20 + 200 + big, r.rows.length]);
});
await t('before 是快照游标：比它新的不导出', async () => {
  const f = fakeAudit(30, () => 0);
  const r = await collectAuditRows({ ...f, before: 21, pageSize: 7 });
  assert.deepEqual(r.rows.map((x) => x.id), Array.from({ length: 20 }, (_, i) => 20 - i));
});
await t('超过上限截断，正好等于上限不算截断', async () => {
  const f = fakeAudit(50, (i) => (i === 45 ? 30 : 0));
  const cut = await collectAuditRows({ ...f, pageSize: 20, max: 10 });
  assert.equal(cut.rows.length, 10);
  assert.equal(cut.truncated, true);
  // 截在会话的命令中间
  const mid = await collectAuditRows({ ...f, pageSize: 20, max: 15 });
  assert.equal(mid.rows.length, 15);
  assert.equal(mid.truncated, true);
  const exact = await collectAuditRows({ ...f, pageSize: 20, max: 80 });
  assert.equal(exact.rows.length, 80);
  assert.equal(exact.truncated, false);
});
await t('取消后在下一次请求前停下', async () => {
  const f = fakeAudit(100, () => 0);
  const ac = new AbortController();
  const r = await collectAuditRows({
    ...f,
    pageSize: 10,
    signal: ac.signal,
    onProgress: (p) => {
      if (p.rows >= 30) ac.abort();
    },
  });
  assert.equal(r.cancelled, true);
  assert.equal(r.rows.length, 30);
  assert.equal(f.calls.page, 3);
});
await t('请求出错时抛出，不吞掉', async () => {
  const fetchPage = async () => {
    throw new Error('boom');
  };
  await assert.rejects(collectAuditRows({ fetchPage, fetchChildren: fetchPage }), /boom/);
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
