'use strict';

const dns = require('node:dns');

// Answers that mean "no such record" rather than "the lookup failed".
const NO_RECORD_CODES = new Set([dns.NODATA, dns.NOTFOUND]);

const SPF_RE = /^v=spf1(\s|$)/i;
const DMARC_RE = /^v\s*=\s*DMARC1\s*(;|$)/i;

function createResolver({ timeoutMs = 5000, tries = 2 } = {}) {
  return new dns.promises.Resolver({ timeout: timeoutMs, tries });
}

function createResolveTxt(options) {
  const resolver = createResolver(options);
  return (name) => resolver.resolveTxt(name);
}

function createResolveMx(options) {
  const resolver = createResolver(options);
  return (name) => resolver.resolveMx(name);
}

function lookupError(name, err) {
  return `DNS lookup for ${name} failed (${(err && (err.code || err.message)) || err})`;
}

/** Look up TXT records, joining each record's character-strings. */
async function lookupTxt(name, resolveTxt) {
  try {
    const answers = await resolveTxt(name);
    return { records: answers.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks))) };
  } catch (err) {
    if (err && NO_RECORD_CODES.has(err.code)) return { records: [] };
    return { error: lookupError(name, err) };
  }
}

/**
 * SPF: TXT records at the apex beginning with "v=spf1".
 * Never throws: { check: 'spf', name, records: string[]|null, error?: string }.
 */
async function checkSpf(domain, { resolveTxt }) {
  const lookup = await lookupTxt(domain, resolveTxt);
  if (lookup.error) return { check: 'spf', name: domain, records: null, error: lookup.error };
  return { check: 'spf', name: domain, records: lookup.records.filter((r) => SPF_RE.test(r.trim())) };
}

/**
 * DMARC: TXT records at _dmarc.<domain> beginning with "v=DMARC1".
 * Never throws: { check: 'dmarc', name, records: string[]|null, error?: string }.
 */
async function checkDmarc(domain, { resolveTxt }) {
  const name = `_dmarc.${domain}`;
  const lookup = await lookupTxt(name, resolveTxt);
  if (lookup.error) return { check: 'dmarc', name, records: null, error: lookup.error };
  return { check: 'dmarc', name, records: lookup.records.filter((r) => DMARC_RE.test(r.trim())) };
}

/** Read the p= policy tag from a DMARC record, or null. */
function dmarcPolicy(record) {
  const match = /(?:^|;)\s*p\s*=\s*([a-z]+)/i.exec(record);
  return match ? match[1].toLowerCase() : null;
}

/**
 * MX: the domain's mail exchangers, lowest priority (most preferred) first.
 * Never throws: { check: 'mx', name, records: {exchange, priority}[]|null, error?: string }.
 */
async function checkMx(domain, { resolveMx }) {
  try {
    const answers = await resolveMx(domain);
    const records = answers
      .map(({ exchange, priority }) => ({ exchange: String(exchange), priority: Number(priority) }))
      .sort((a, b) => a.priority - b.priority);
    return { check: 'mx', name: domain, records };
  } catch (err) {
    if (err && NO_RECORD_CODES.has(err.code)) return { check: 'mx', name: domain, records: [] };
    return { check: 'mx', name: domain, records: null, error: lookupError(domain, err) };
  }
}

/** RFC 7505 "null MX": a single MX for the root name, meaning the domain accepts no mail. */
function isNullMx(records) {
  return records.length === 1 && (records[0].exchange === '' || records[0].exchange === '.');
}

module.exports = { createResolveTxt, createResolveMx, lookupTxt, checkSpf, checkDmarc, dmarcPolicy, checkMx, isNullMx };
