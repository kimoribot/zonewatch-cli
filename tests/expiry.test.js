'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { findRdapBaseUrls, rdapDomainUrl, extractExpiry, createExpiryChecker } = require('../src/checks/expiry');
const { HttpError } = require('../src/http');
const { BOOTSTRAP_URL, loadFixture, rdapExpiring, stubFetchJson } = require('./helpers');

const bootstrap = loadFixture('iana-dns.json');

test('bootstrap: finds the RDAP server for the TLD', () => {
  assert.deepEqual(findRdapBaseUrls(bootstrap, 'example.com'), ['https://rdap.verisign.com/com/v1/']);
  assert.deepEqual(findRdapBaseUrls(bootstrap, 'shop.example.org'), ['https://rdap.publicinterestregistry.org/rdap/']);
  assert.deepEqual(findRdapBaseUrls(bootstrap, 'example.zz'), []);
});

test('bootstrap: longest label match wins and only HTTPS servers are used', () => {
  const custom = {
    services: [
      [['uk'], ['https://rdap.nominet.example/uk/']],
      [['co.uk'], ['http://insecure.example/', 'https://rdap.co-uk.example/']],
    ],
  };
  assert.deepEqual(findRdapBaseUrls(custom, 'shop.co.uk'), ['https://rdap.co-uk.example/']);
  assert.deepEqual(findRdapBaseUrls(custom, 'example.uk'), ['https://rdap.nominet.example/uk/']);
  assert.deepEqual(findRdapBaseUrls({ nonsense: true }, 'example.uk'), []);
});

test('rdapDomainUrl joins base and name with exactly one slash', () => {
  assert.equal(rdapDomainUrl('https://rdap.example/rdap/', 'a.com'), 'https://rdap.example/rdap/domain/a.com');
  assert.equal(rdapDomainUrl('https://rdap.example/rdap', 'a.com'), 'https://rdap.example/rdap/domain/a.com');
});

test('extractExpiry reads the expiration event', () => {
  assert.equal(extractExpiry(loadFixture('rdap-domain.json')).toISOString(), '2027-08-13T04:00:00.000Z');
  assert.equal(extractExpiry(loadFixture('rdap-no-expiry.json')), null);
  assert.equal(extractExpiry({ events: [{ eventAction: 'expiration', eventDate: 'not a date' }] }), null);
  assert.equal(extractExpiry(null), null);
});

test('checkExpiry: returns the registry expiry date', async () => {
  const fetchJson = stubFetchJson({
    [BOOTSTRAP_URL]: bootstrap,
    'https://rdap.verisign.com/com/v1/domain/example.com': loadFixture('rdap-domain.json'),
  });
  const result = await createExpiryChecker({ fetchJson })('example.com');
  assert.deepEqual(result, { check: 'expiry', expiresAt: new Date('2027-08-13T04:00:00Z') });
});

test('checkExpiry: fetches the bootstrap once for many domains', async () => {
  const expiry = new Date('2027-01-01T00:00:00Z');
  const fetchJson = stubFetchJson({
    [BOOTSTRAP_URL]: bootstrap,
    'https://rdap.verisign.com/com/v1/domain/a.com': rdapExpiring('a.com', expiry),
    'https://rdap.verisign.com/net/v1/domain/b.net': rdapExpiring('b.net', expiry),
  });
  const checkExpiry = createExpiryChecker({ fetchJson });
  await Promise.all([checkExpiry('a.com'), checkExpiry('b.net')]);
  assert.equal(fetchJson.calls.filter((url) => url === BOOTSTRAP_URL).length, 1);
});

test('checkExpiry: registry without an expiry date reports unknown, not a crash', async () => {
  const fetchJson = stubFetchJson({
    [BOOTSTRAP_URL]: bootstrap,
    'https://rdap.publicinterestregistry.org/rdap/domain/noexpiry.org': loadFixture('rdap-no-expiry.json'),
  });
  const result = await createExpiryChecker({ fetchJson })('noexpiry.org');
  assert.equal(result.expiresAt, null);
  assert.match(result.error, /\.org registry does not publish an expiry date/);
});

test('checkExpiry: RDAP server unavailable reports unknown', async () => {
  const fetchJson = stubFetchJson({
    [BOOTSTRAP_URL]: bootstrap,
    'https://pubapi.registry.google/rdap/domain/down.dev': new HttpError('HTTP 503', { status: 503 }),
  });
  const result = await createExpiryChecker({ fetchJson })('down.dev');
  assert.equal(result.expiresAt, null);
  assert.match(result.error, /RDAP lookup failed: HTTP 503/);
});

test('checkExpiry: tries the next listed server when one fails', async () => {
  const custom = { services: [[['test'], ['https://one.example/', 'https://two.example/']]] };
  const fetchJson = stubFetchJson({
    [BOOTSTRAP_URL]: custom,
    'https://one.example/domain/a.test': new HttpError('request failed: ECONNRESET'),
    'https://two.example/domain/a.test': rdapExpiring('a.test', new Date('2027-05-01T00:00:00Z')),
  });
  const result = await createExpiryChecker({ fetchJson })('a.test');
  assert.equal(result.expiresAt.toISOString(), '2027-05-01T00:00:00.000Z');
});

test('checkExpiry: name unknown to the registry (404) reports unknown with a hint', async () => {
  const fetchJson = stubFetchJson({ [BOOTSTRAP_URL]: bootstrap });
  const result = await createExpiryChecker({ fetchJson })('www.example.com');
  assert.equal(result.expiresAt, null);
  assert.match(result.error, /no RDAP record.*not a subdomain/);
});

test('checkExpiry: TLD missing from the bootstrap reports unknown', async () => {
  const fetchJson = stubFetchJson({ [BOOTSTRAP_URL]: bootstrap });
  const result = await createExpiryChecker({ fetchJson })('example.zz');
  assert.deepEqual(result, { check: 'expiry', expiresAt: null, error: 'no RDAP service is listed for .zz' });
});

test('checkExpiry: bootstrap download failure reports unknown for every domain', async () => {
  const fetchJson = stubFetchJson({ [BOOTSTRAP_URL]: new HttpError('request failed: timed out after 15s') });
  const checkExpiry = createExpiryChecker({ fetchJson });
  for (const domain of ['a.com', 'b.org']) {
    const result = await checkExpiry(domain);
    assert.equal(result.expiresAt, null);
    assert.match(result.error, /could not load the IANA RDAP bootstrap \(request failed: timed out/);
  }
  assert.equal(fetchJson.calls.length, 1);
});
