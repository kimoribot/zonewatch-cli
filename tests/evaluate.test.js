'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluateCheck, evaluateDomain, worstLevel, daysUntil } = require('../src/evaluate');
const { NOW, daysFromNow } = require('./helpers');

const options = { warnDays: 30, failDays: 7, now: NOW };
const dated = (check, days) => evaluateCheck({ check, expiresAt: daysFromNow(days) }, options);

test('daysUntil rounds down and goes negative after expiry', () => {
  assert.equal(daysUntil(daysFromNow(10), NOW), 10);
  assert.equal(daysUntil(new Date(NOW.getTime() - 1), NOW), -1);
});

test('expiry thresholds: ok above warn-days, warn inside it, fail inside fail-days', () => {
  assert.equal(dated('expiry', 31).level, 'ok');
  assert.equal(dated('expiry', 30).level, 'warn');
  assert.equal(dated('expiry', 8).level, 'warn');
  assert.equal(dated('expiry', 7).level, 'fail');
  assert.equal(dated('tls', 0).level, 'fail');
});

test('expired domain fails with a clear message', () => {
  const cell = dated('expiry', -9);
  assert.equal(cell.level, 'fail');
  assert.match(cell.text, /\(expired 9 days ago\)$/);
  assert.equal(cell.note, 'Domain registration expired 9 days ago');
});

test('near-expiry certificate warns with date and days left', () => {
  const cell = dated('tls', 20);
  assert.equal(cell.level, 'warn');
  assert.equal(cell.text, '2026-12-30 (20 days left)');
  assert.equal(cell.note, 'TLS certificate expires 2026-12-30 (20 days left)');
});

test('ok cells carry no note; singular day wording', () => {
  assert.equal(dated('expiry', 200).note, undefined);
  assert.match(dated('tls', 1).text, /\(1 day left\)/);
  assert.match(dated('tls', 0).text, /expires within 24 hours/);
});

test('missing expiry data is unknown, with the reason', () => {
  const cell = evaluateCheck({ check: 'expiry', expiresAt: null, error: 'no RDAP service is listed for .zz' }, options);
  assert.deepEqual(cell, { level: 'unknown', text: 'unknown', note: 'Domain registration: no RDAP service is listed for .zz' });
});

test('SPF/DMARC: present is ok, missing or duplicated is a warning, failed lookup is unknown', () => {
  const spf = (records, error) => evaluateCheck({ check: 'spf', name: 'a.com', records, error }, options);
  const dmarc = (records) => evaluateCheck({ check: 'dmarc', name: '_dmarc.a.com', records }, options);

  assert.deepEqual(spf(['v=spf1 -all']), { level: 'ok', text: 'present' });
  assert.deepEqual(dmarc(['v=DMARC1; p=reject']), { level: 'ok', text: 'p=reject' });
  assert.deepEqual(dmarc(['v=DMARC1; rua=mailto:x@a.com']), { level: 'ok', text: 'present' });

  const missing = dmarc([]);
  assert.equal(missing.level, 'warn');
  assert.equal(missing.text, 'missing');
  assert.equal(missing.note, 'DMARC: no record found at _dmarc.a.com');

  assert.equal(spf(['v=spf1 -all', 'v=spf1 ~all']).level, 'warn');
  assert.equal(spf(null, 'DNS lookup for a.com failed (ESERVFAIL)').level, 'unknown');
});

test('MX: primary exchanger is ok, null MX is ok, missing is a warning, failed lookup is unknown', () => {
  const mx = (records, error) => evaluateCheck({ check: 'mx', name: 'a.com', records, error }, options);
  assert.deepEqual(mx([{ exchange: 'mx.a.com', priority: 10 }]), { level: 'ok', text: 'mx.a.com' });
  assert.deepEqual(
    mx([
      { exchange: 'mx1.a.com', priority: 10 },
      { exchange: 'mx2.a.com', priority: 20 },
      { exchange: 'mx3.a.com', priority: 30 },
    ]),
    { level: 'ok', text: 'mx1.a.com (+2)' },
  );
  assert.deepEqual(mx([{ exchange: '', priority: 0 }]), { level: 'ok', text: 'null MX (accepts no mail)' });
  assert.deepEqual(mx([]), { level: 'warn', text: 'missing', note: 'MX: no record found at a.com' });
  assert.deepEqual(mx(null, 'DNS lookup for a.com failed (ETIMEOUT)'), {
    level: 'unknown',
    text: 'unknown',
    note: 'MX: DNS lookup for a.com failed (ETIMEOUT)',
  });
});

test('row status is the worst level: fail > warn > unknown > ok', () => {
  assert.equal(worstLevel(['ok', 'unknown']), 'unknown');
  assert.equal(worstLevel(['unknown', 'warn', 'ok']), 'warn');
  assert.equal(worstLevel(['warn', 'fail', 'unknown']), 'fail');
  assert.equal(worstLevel([]), 'ok');

  const row = evaluateDomain(
    'a.com',
    {
      expiry: { check: 'expiry', expiresAt: daysFromNow(100) },
      dmarc: { check: 'dmarc', name: '_dmarc.a.com', records: [] },
    },
    options,
  );
  assert.equal(row.status, 'warn');
  assert.deepEqual(Object.keys(row.cells), ['expiry', 'dmarc']);
});
