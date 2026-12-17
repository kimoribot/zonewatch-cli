'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { checkSpf, checkDmarc, dmarcPolicy, lookupTxt, checkMx, isNullMx } = require('../src/checks/dns');
const { stubResolveTxt, stubResolveMx } = require('./helpers');

const zone = {
  'example.com': ['google-site-verification=abc123', 'v=spf1 include:_spf.example.net -all'],
  '_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:dmarc@example.com'],
  'split.com': [['v=spf1 include:_spf.one.example ', 'include:_spf.two.example ~all']],
  'nospf.com': ['some-other-verification=xyz'],
  'twospf.com': ['v=spf1 -all', 'v=spf1 include:x.example ~all'],
  '_dmarc.notdmarc.com': ['v=spf1 -all', 'xv=DMARC1; p=none'],
  'servfail.com': 'ESERVFAIL',
  '_dmarc.timeout.com': 'ETIMEOUT',
  '_dmarc.nodata.com': 'ENODATA',
};
const deps = { resolveTxt: stubResolveTxt(zone) };

test('lookupTxt joins multi-string TXT records', async () => {
  assert.deepEqual(await lookupTxt('split.com', deps.resolveTxt), {
    records: ['v=spf1 include:_spf.one.example include:_spf.two.example ~all'],
  });
});

test('SPF: finds the v=spf1 record among other TXT records', async () => {
  const result = await checkSpf('example.com', deps);
  assert.deepEqual(result.records, ['v=spf1 include:_spf.example.net -all']);
});

test('SPF: none present, NXDOMAIN, multiple, and lookup failure', async () => {
  assert.deepEqual((await checkSpf('nospf.com', deps)).records, []);
  assert.deepEqual((await checkSpf('nxdomain.com', deps)).records, []);
  assert.equal((await checkSpf('twospf.com', deps)).records.length, 2);
  const failed = await checkSpf('servfail.com', deps);
  assert.equal(failed.records, null);
  assert.match(failed.error, /DNS lookup for servfail.com failed \(ESERVFAIL\)/);
});

test('DMARC: reads the record at _dmarc.<domain>', async () => {
  const result = await checkDmarc('example.com', deps);
  assert.equal(result.name, '_dmarc.example.com');
  assert.deepEqual(result.records, ['v=DMARC1; p=reject; rua=mailto:dmarc@example.com']);
});

test('DMARC: missing (NXDOMAIN or NODATA) gives an empty list', async () => {
  assert.deepEqual((await checkDmarc('nodmarc.com', deps)).records, []);
  assert.deepEqual((await checkDmarc('nodata.com', deps)).records, []);
});

test('DMARC: records that do not start with v=DMARC1 are ignored', async () => {
  assert.deepEqual((await checkDmarc('notdmarc.com', deps)).records, []);
});

test('DMARC: a DNS timeout is a failed lookup, not a missing record', async () => {
  const result = await checkDmarc('timeout.com', deps);
  assert.equal(result.records, null);
  assert.match(result.error, /ETIMEOUT/);
});

test('dmarcPolicy reads p= and ignores sp=', () => {
  assert.equal(dmarcPolicy('v=DMARC1; p=Quarantine; pct=100'), 'quarantine');
  assert.equal(dmarcPolicy('v=DMARC1; sp=none; rua=mailto:x@example.com'), null);
});

const mxDeps = {
  resolveMx: stubResolveMx({
    'example.com': [
      { exchange: 'alt.mx.example.net', priority: 20 },
      { exchange: 'mx.example.net', priority: 5 },
    ],
    'nomail.com': [{ exchange: '', priority: 0 }],
    'nodata.com': 'ENODATA',
    'servfail.com': 'ESERVFAIL',
  }),
};

test('MX: records sorted by priority, most preferred first', async () => {
  assert.deepEqual(await checkMx('example.com', mxDeps), {
    check: 'mx',
    name: 'example.com',
    records: [
      { exchange: 'mx.example.net', priority: 5 },
      { exchange: 'alt.mx.example.net', priority: 20 },
    ],
  });
});

test('MX: NXDOMAIN or NODATA is no record; other errors are a failed lookup', async () => {
  assert.deepEqual((await checkMx('nxdomain.com', mxDeps)).records, []);
  assert.deepEqual((await checkMx('nodata.com', mxDeps)).records, []);
  const failed = await checkMx('servfail.com', mxDeps);
  assert.equal(failed.records, null);
  assert.equal(failed.error, 'DNS lookup for servfail.com failed (ESERVFAIL)');
  const thrown = await checkMx('x.com', {
    resolveMx: () => {
      throw new TypeError('boom');
    },
  });
  assert.equal(thrown.error, 'DNS lookup for x.com failed (boom)');
});

test('isNullMx: a single MX for the root name (RFC 7505)', async () => {
  assert.equal(isNullMx((await checkMx('nomail.com', mxDeps)).records), true);
  assert.equal(isNullMx([{ exchange: '.', priority: 0 }]), true);
  assert.equal(isNullMx((await checkMx('example.com', mxDeps)).records), false);
  assert.equal(isNullMx([]), false);
});
