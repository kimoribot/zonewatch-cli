'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { fetchCertificate, parseCertDate, checkTls } = require('../src/checks/tls');
const { loadFixture, stubGetCertificate } = require('./helpers');

/** A fake tls.connect that records its options and lets the test drive socket events. */
function fakeConnect(drive) {
  const calls = [];
  const connect = (options) => {
    const socket = new EventEmitter();
    socket.destroyed = false;
    socket.destroy = () => {
      socket.destroyed = true;
    };
    socket.setTimeout = (ms, onTimeout) => {
      socket.timeoutMs = ms;
      socket.onTimeout = onTimeout;
    };
    socket.getPeerCertificate = () => socket.peerCertificate;
    calls.push({ options, socket });
    process.nextTick(() => drive(socket));
    return socket;
  };
  connect.calls = calls;
  return connect;
}

test('fetchCertificate connects with SNI = domain and reads valid_to', async () => {
  const peer = loadFixture('peer-certificate.json');
  const connect = fakeConnect((socket) => {
    socket.peerCertificate = peer;
    socket.emit('secureConnect');
  });
  const cert = await fetchCertificate('healthy.com', { connect });
  assert.deepEqual(cert, { validTo: 'Feb  8 08:15:41 2027 GMT' });
  const [{ options, socket }] = connect.calls;
  assert.equal(options.host, 'healthy.com');
  assert.equal(options.servername, 'healthy.com');
  assert.equal(options.port, 443);
  assert.equal(options.rejectUnauthorized, false, 'expired certificates must still be readable');
  assert.equal(socket.destroyed, true, 'connection is closed after reading the certificate');
});

test('fetchCertificate rejects on connection errors and ignores later errors', async () => {
  const connect = fakeConnect((socket) => {
    socket.emit('error', Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }));
    socket.emit('error', new Error('late error must not throw'));
  });
  await assert.rejects(fetchCertificate('down.com', { connect }), { code: 'ECONNREFUSED' });
});

test('fetchCertificate rejects on timeout', async () => {
  const connect = fakeConnect((socket) => socket.onTimeout());
  await assert.rejects(fetchCertificate('slow.com', { connect, timeoutMs: 2000 }), /timed out after 2s/);
  assert.equal(connect.calls[0].socket.timeoutMs, 2000);
});

test('fetchCertificate rejects when no certificate is presented', async () => {
  const connect = fakeConnect((socket) => {
    socket.peerCertificate = {};
    socket.emit('secureConnect');
  });
  await assert.rejects(fetchCertificate('nocert.com', { connect }), /did not present a certificate/);
});

test('parseCertDate understands OpenSSL date strings', () => {
  assert.equal(parseCertDate('Feb  8 08:15:41 2027 GMT').toISOString(), '2027-02-08T08:15:41.000Z');
  assert.equal(parseCertDate('Dec 31 23:59:59 2026 GMT').toISOString(), '2026-12-31T23:59:59.000Z');
  assert.equal(parseCertDate('garbage'), null);
  assert.equal(parseCertDate(undefined), null);
});

test('checkTls returns the certificate expiry', async () => {
  const expiry = new Date('2027-02-08T08:15:41Z');
  const result = await checkTls('healthy.com', { getCertificate: stubGetCertificate({ 'healthy.com': expiry }) });
  assert.deepEqual(result, { check: 'tls', expiresAt: expiry });
});

test('checkTls reports connection failures as unknown', async () => {
  const result = await checkTls('down.com', { getCertificate: stubGetCertificate({}) });
  assert.equal(result.expiresAt, null);
  assert.equal(result.error, 'could not read the certificate from down.com:443 (ECONNREFUSED)');
});

test('checkTls reports unparseable dates as unknown', async () => {
  const result = await checkTls('odd.com', { getCertificate: async () => ({ validTo: 'whenever' }) });
  assert.equal(result.expiresAt, null);
  assert.match(result.error, /could not parse/);
});
