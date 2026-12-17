'use strict';

const tls = require('node:tls');

const DEFAULT_PORT = 443;
const DEFAULT_TIMEOUT_MS = 10000;

/**
 * Connect to domain:443 with SNI = domain and read the leaf certificate.
 * Resolves to { validTo } (OpenSSL date string such as "Mar  1 12:00:00 2027 GMT").
 *
 * Verification is deliberately off: an expired or otherwise invalid
 * certificate must still be readable so its expiry date can be reported.
 * Nothing is sent over the connection; it is closed after the handshake.
 */
function fetchCertificate(domain, { connect = tls.connect, port = DEFAULT_PORT, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    let socket;
    let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      if (socket) socket.destroy();
      if (err) reject(err);
      else resolve(value);
    };

    try {
      socket = connect({ host: domain, port, servername: domain, rejectUnauthorized: false });
    } catch (err) {
      finish(err);
      return;
    }

    socket.setTimeout(timeoutMs, () => finish(Object.assign(new Error(`timed out after ${Math.round(timeoutMs / 1000)}s`), { code: 'ETIMEDOUT' })));
    // Keep listening after settling so a late error cannot become an uncaught exception.
    socket.on('error', (err) => finish(err));
    socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate();
      if (!cert || !cert.valid_to) {
        finish(new Error('the server did not present a certificate'));
        return;
      }
      finish(null, { validTo: cert.valid_to });
    });
  });
}

function parseCertDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * Check the TLS certificate expiry for a domain.
 * Never throws: { check: 'tls', expiresAt: Date|null, error?: string }.
 */
async function checkTls(domain, { getCertificate = fetchCertificate } = {}) {
  let cert;
  try {
    cert = await getCertificate(domain);
  } catch (err) {
    const reason = (err && (err.code || err.message)) || String(err);
    return { check: 'tls', expiresAt: null, error: `could not read the certificate from ${domain}:${DEFAULT_PORT} (${reason})` };
  }
  const expiresAt = parseCertDate(cert && cert.validTo);
  if (!expiresAt) {
    return { check: 'tls', expiresAt: null, error: `could not parse the certificate expiry date "${cert && cert.validTo}"` };
  }
  return { check: 'tls', expiresAt };
}

module.exports = { fetchCertificate, parseCertDate, checkTls };
