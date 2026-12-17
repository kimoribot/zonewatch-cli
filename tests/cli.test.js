'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { main, parseArgs, normalizeDomain, auditLink, renderText, UsageError, AUDIT_BASE } = require('../src/cli');
const { rdapDomainUrl } = require('../src/checks/expiry');
const { NOW, BOOTSTRAP_URL, loadFixture, rdapExpiring, daysFromNow, stubFetchJson, stubResolveTxt, stubResolveMx, stubGetCertificate } = require('./helpers');

function healthyDeps(overrides = {}) {
  const routes = {
    [BOOTSTRAP_URL]: loadFixture('iana-dns.json'),
    [rdapDomainUrl('https://rdap.verisign.com/com/v1/', 'example.com')]: rdapExpiring('example.com', daysFromNow(200)),
    [rdapDomainUrl('https://rdap.verisign.com/com/v1/', 'expiring.com')]: rdapExpiring('expiring.com', daysFromNow(2)),
  };
  return {
    fetchJson: stubFetchJson(routes),
    resolveTxt: stubResolveTxt({
      'example.com': ['v=spf1 -all'],
      '_dmarc.example.com': ['v=DMARC1; p=reject'],
      'expiring.com': ['v=spf1 -all'],
      '_dmarc.expiring.com': ['v=DMARC1; p=none'],
    }),
    resolveMx: stubResolveMx({
      'example.com': [{ exchange: 'mx.example.com', priority: 10 }],
      'expiring.com': [{ exchange: 'mx.expiring.com', priority: 10 }],
    }),
    getCertificate: stubGetCertificate({
      'example.com': daysFromNow(60),
      'expiring.com': daysFromNow(60),
    }),
    now: () => NOW,
    ...overrides,
  };
}

function collect() {
  const out = [];
  const errs = [];
  return {
    log: (line) => out.push(String(line)),
    err: (line) => errs.push(String(line)),
    out,
    errs,
  };
}

test('parseArgs: defaults', () => {
  const o = parseArgs(['example.com']);
  assert.deepEqual(o.domains, ['example.com']);
  assert.deepEqual(o.checks, ['expiry', 'tls', 'spf', 'dmarc']);
  assert.equal(o.warnDays, 30);
  assert.equal(o.failDays, 7);
  assert.equal(o.json, false);
});

test('parseArgs: flags and values, = and spaced forms', () => {
  const o = parseArgs(['--json', '--mx', '--warn-days=45', '--fail-days', '10', 'a.com', 'b.com', 'a.com']);
  assert.equal(o.json, true);
  assert.deepEqual(o.checks, ['expiry', 'tls', 'spf', 'dmarc', 'mx']);
  assert.equal(o.warnDays, 45);
  assert.equal(o.failDays, 10);
  assert.deepEqual(o.domains, ['a.com', 'b.com']);
});

test('parseArgs: fail-days greater than warn-days is a usage error', () => {
  assert.throws(() => parseArgs(['--fail-days', '60', 'a.com']), UsageError);
});

test('parseArgs: unknown option is a usage error', () => {
  assert.throws(() => parseArgs(['--nope', 'a.com']), UsageError);
});

test('normalizeDomain: strips URLs, case, trailing dot; rejects junk', () => {
  assert.equal(normalizeDomain('https://Example.COM/path?x=1'), 'example.com');
  assert.equal(normalizeDomain('example.com.'), 'example.com');
  assert.equal(normalizeDomain('http://example.com:8443'), 'example.com');
  assert.throws(() => normalizeDomain('1.2.3.4'), UsageError);
  assert.throws(() => normalizeDomain('localhost'), UsageError);
  assert.throws(() => normalizeDomain('not a domain'), UsageError);
});

test('auditLink links the free bulk audit with the same domains', () => {
  assert.equal(auditLink(['a.com', 'b.com']), `${AUDIT_BASE}?domains=a.com,b.com`);
});

test('main: healthy domain exits 0 and prints a report card + audit link', async () => {
  const c = collect();
  const code = await main({ argv: ['example.com'], deps: healthyDeps(), log: c.log, err: c.err, env: { NO_COLOR: '1' } });
  assert.equal(code, 0);
  const text = c.out.join('\n');
  assert.match(text, /✔ example\.com/);
  assert.match(text, /Domain registration\s+\d{4}-\d{2}-\d{2} \(\d+ days left\)/);
  assert.match(text, /SPF\s+present/);
  assert.match(text, /DMARC\s+p=reject/);
  assert.match(text, new RegExp(`audit\\?domains=example\\.com`));
  assert.deepEqual(c.errs, []);
});

test('main: expiring domain exits 1 with a fail line and a note', async () => {
  const c = collect();
  const code = await main({ argv: ['expiring.com'], deps: healthyDeps(), log: c.log, err: c.err, env: { NO_COLOR: '1' } });
  assert.equal(code, 1);
  const text = c.out.join('\n');
  assert.match(text, /✖ expiring\.com/);
  assert.match(text, /Domain registration expires .* \(2 days left\)/);
});

test('main: --json prints machine-readable rows', async () => {
  const c = collect();
  const code = await main({ argv: ['--json', 'example.com'], deps: healthyDeps(), log: c.log, err: c.err, env: {} });
  assert.equal(code, 0);
  const report = JSON.parse(c.out.join('\n'));
  assert.equal(report.rows.length, 1);
  assert.equal(report.rows[0].domain, 'example.com');
  assert.equal(report.rows[0].status, 'ok');
  assert.equal(report.rows[0].cells.dmarc.level, 'ok');
  assert.equal(report.rows[0].cells.dmarc.text, 'p=reject');
  assert.equal(typeof report.checkedAt, 'string');
});

test('main: no domains prints usage and exits 2', async () => {
  const c = collect();
  const code = await main({ argv: [], deps: healthyDeps(), log: c.log, err: c.err, env: {} });
  assert.equal(code, 2);
  assert.match(c.errs.join('\n'), /Usage: zonewatch/);
});

test('main: bad domain is a usage error, exit 2', async () => {
  const c = collect();
  const code = await main({ argv: ['not a domain'], deps: healthyDeps(), log: c.log, err: c.err, env: {} });
  assert.equal(code, 2);
  assert.match(c.errs.join('\n'), /not a valid domain/);
});

test('main: more than 10 domains is refused', async () => {
  const c = collect();
  const argv = Array.from({ length: 11 }, (_, i) => `d${i}.com`);
  const code = await main({ argv, deps: healthyDeps(), log: c.log, err: c.err, env: {} });
  assert.equal(code, 2);
  assert.match(c.errs.join('\n'), /at most 10 domains/);
});

test('main: --help and --version exit 0', async () => {
  const c = collect();
  assert.equal(await main({ argv: ['--help'], deps: healthyDeps(), log: c.log, err: c.err, env: {} }), 0);
  assert.match(c.out.join('\n'), /Usage: zonewatch/);
  const c2 = collect();
  assert.equal(await main({ argv: ['--version'], deps: healthyDeps(), log: c2.log, err: c2.err, env: {} }), 0);
  assert.match(c2.out.join('\n'), /^zonewatch \d+\.\d+\.\d+$/);
});

test('renderText: color mode wraps statuses in ANSI codes', () => {
  const report = {
    checkedAt: NOW,
    checks: ['expiry'],
    rows: [{ domain: 'a.com', status: 'fail', cells: { expiry: { level: 'fail', text: '2026-12-09 (expired 1 day ago)', note: 'Domain registration expired 1 day ago' } } }],
  };
  const text = renderText(report, { color: true });
  assert.ok(text.includes('\x1b[31m✖\x1b[0m'), 'fail cell is red');
  assert.ok(text.includes('↳'), 'note line present');
});
