'use strict';

// Shared offline stubs for RDAP (HTTP), DNS and TLS. Nothing here touches the network.

const fs = require('node:fs');
const path = require('node:path');
const { HttpError } = require('../src/http');

const DAY_MS = 24 * 60 * 60 * 1000;
const NOW = new Date('2026-12-10T12:00:00Z');
const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function loadFixture(name) {
  return JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8'));
}

/** A Date exactly `days` whole days after NOW (plus an hour, so flooring gives `days`). */
function daysFromNow(days) {
  return new Date(NOW.getTime() + days * DAY_MS + 60 * 60 * 1000);
}

/** The RDAP fixture for `domain` with its expiration event moved to `date`. */
function rdapExpiring(domain, date) {
  const rdap = loadFixture('rdap-domain.json');
  rdap.ldhName = domain.toUpperCase();
  rdap.events = rdap.events.map((event) =>
    event.eventAction === 'expiration' ? { ...event, eventDate: date.toISOString() } : event,
  );
  return rdap;
}

/** Format a Date the way OpenSSL / getPeerCertificate().valid_to does. */
function opensslDate(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const day = String(date.getUTCDate()).padStart(2, ' ');
  const time = `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}`;
  return `${MONTHS[date.getUTCMonth()]} ${day} ${time} ${date.getUTCFullYear()} GMT`;
}

/**
 * fetchJson stub. routes maps URL -> JSON body, Error (thrown), or function.
 * Unknown URLs answer like an RDAP server's 404.
 */
function stubFetchJson(routes) {
  const calls = [];
  const fetchJson = async (url) => {
    calls.push(url);
    const route = routes[url];
    if (route === undefined) throw new HttpError('HTTP 404', { url, status: 404 });
    if (route instanceof Error) throw route;
    if (typeof route === 'function') return route();
    return structuredClone(route);
  };
  fetchJson.calls = calls;
  return fetchJson;
}

function dnsError(code, name) {
  return Object.assign(new Error(`queryTxt ${code} ${name}`), { code, hostname: name });
}

/**
 * resolveTxt stub. zone maps name -> array of TXT strings (or of chunk arrays),
 * or an error code string. Unknown names answer NXDOMAIN (ENOTFOUND).
 */
function stubResolveTxt(zone) {
  return async (name) => {
    const answer = zone[name];
    if (answer === undefined) throw dnsError('ENOTFOUND', name);
    if (typeof answer === 'string') throw dnsError(answer, name);
    return answer.map((record) => (Array.isArray(record) ? record : [record]));
  };
}

/**
 * resolveMx stub. zone maps name -> array of { exchange, priority }, or an
 * error code string. Unknown names answer NXDOMAIN (ENOTFOUND).
 */
function stubResolveMx(zone) {
  const calls = [];
  const resolveMx = async (name) => {
    calls.push(name);
    const answer = zone[name];
    if (answer === undefined) throw dnsError('ENOTFOUND', name);
    if (typeof answer === 'string') throw dnsError(answer, name);
    return answer.map((record) => ({ ...record }));
  };
  resolveMx.calls = calls;
  return resolveMx;
}

/** getCertificate stub. certs maps domain -> Date (expiry) or Error. Unknown domains refuse the connection. */
function stubGetCertificate(certs) {
  return async (domain) => {
    const cert = certs[domain];
    if (cert === undefined) throw Object.assign(new Error(`connect ECONNREFUSED ${domain}:443`), { code: 'ECONNREFUSED' });
    if (cert instanceof Error) throw cert;
    return { validTo: opensslDate(cert) };
  };
}

/** Deps that fail the test if any network-backed function is called. */
function forbiddenDeps() {
  const forbid = (what) => () => {
    throw new Error(`${what} must not be called`);
  };
  return {
    fetchJson: forbid('fetchJson'),
    resolveTxt: forbid('resolveTxt'),
    resolveMx: forbid('resolveMx'),
    getCertificate: forbid('getCertificate'),
    now: () => NOW,
  };
}

module.exports = {
  DAY_MS,
  NOW,
  BOOTSTRAP_URL,
  loadFixture,
  daysFromNow,
  rdapExpiring,
  opensslDate,
  stubFetchJson,
  stubResolveTxt,
  stubResolveMx,
  stubGetCertificate,
  dnsError,
  forbiddenDeps,
};
