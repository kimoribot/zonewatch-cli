'use strict';

// zonewatch CLI: a domain report card in your terminal.
// Same checks and policy as the zonewatch GitHub Action and
// https://zonewatch.symlink.online — registration expiry (RDAP), TLS
// certificate, SPF, DMARC (MX opt-in). Zero dependencies.

const { domainToASCII } = require('node:url');
const { fetchJson } = require('./http');
const { createExpiryChecker } = require('./checks/expiry');
const { checkTls, fetchCertificate } = require('./checks/tls');
const { checkSpf, checkDmarc, checkMx, createResolveTxt, createResolveMx } = require('./checks/dns');
const { evaluateDomain } = require('./evaluate');

const MAX_DOMAINS = 10;
const DEFAULT_WARN_DAYS = 30;
const DEFAULT_FAIL_DAYS = 7;
const DEFAULT_CHECKS = Object.freeze(['expiry', 'tls', 'spf', 'dmarc']);
const AUDIT_BASE = 'https://zonewatch.symlink.online/audit';
const PACKAGE_NAME = 'zonewatch';

class UsageError extends Error {}

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function isValidHostname(name) {
  if (!name || typeof name !== 'string') return false;
  if (name.length > 253) return false;
  const labels = name.split('.');
  if (labels.length < 2) return false;
  if (!labels.every((label) => LABEL_RE.test(label))) return false;
  // The top-level label must contain a letter; this rejects IP addresses.
  return /[a-z]/.test(labels[labels.length - 1]);
}

/** Normalise one domain to lowercase ASCII (punycode for IDNs), or throw UsageError. */
function normalizeDomain(raw) {
  const trimmed = String(raw).trim().toLowerCase().replace(/\.$/, '');
  // Accept URLs pasted from a browser: strip scheme, path, query, port.
  const bare = trimmed
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
  const ascii = domainToASCII(bare);
  if (!ascii || !isValidHostname(ascii)) {
    throw new UsageError(`"${raw}" is not a valid domain name (use a bare name such as example.com)`);
  }
  return ascii;
}

function parseArgs(argv) {
  const options = {
    domains: [],
    checks: [...DEFAULT_CHECKS],
    warnDays: DEFAULT_WARN_DAYS,
    failDays: DEFAULT_FAIL_DAYS,
    json: false,
    help: false,
    version: false,
  };
  const days = (name, raw) => {
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 0 || n > 3650) {
      throw new UsageError(`--${name} expects a whole number of days between 0 and 3650`);
    }
    return n;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const eq = arg.indexOf('=');
    const flag = eq === -1 ? arg : arg.slice(0, eq);
    const inlineValue = eq === -1 ? null : arg.slice(eq + 1);
    const value = () => {
      if (inlineValue !== null) return inlineValue;
      i += 1;
      if (i >= argv.length) throw new UsageError(`${flag} expects a value`);
      return argv[i];
    };
    if (flag === '--help' || flag === '-h') options.help = true;
    else if (flag === '--version' || flag === '-v' || flag === '-V') options.version = true;
    else if (flag === '--json') options.json = true;
    else if (flag === '--mx') options.checks.push('mx');
    else if (flag === '--warn-days') options.warnDays = days('warn-days', value());
    else if (flag === '--fail-days') options.failDays = days('fail-days', value());
    else if (arg.startsWith('-')) throw new UsageError(`unknown option "${arg}"`);
    else options.domains.push(normalizeDomain(arg));
  }
  options.domains = [...new Set(options.domains)];
  if (options.warnDays < options.failDays) {
    throw new UsageError(`--fail-days (${options.failDays}) must not be greater than --warn-days (${options.warnDays})`);
  }
  return options;
}

/** Real network implementations. Tests pass stubs instead. */
function createDefaultDeps() {
  return {
    fetchJson: (url, opts) => fetchJson(url, opts),
    resolveTxt: createResolveTxt(),
    resolveMx: createResolveMx(),
    getCertificate: (domain) => fetchCertificate(domain),
    now: () => new Date(),
  };
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index], index);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

/** Run every check for every domain and evaluate the results. */
async function checkDomains({ domains, checks, warnDays, failDays }, deps) {
  const checkExpiry = createExpiryChecker({ fetchJson: deps.fetchJson });
  const runners = {
    expiry: (domain) => checkExpiry(domain),
    tls: (domain) => checkTls(domain, { getCertificate: deps.getCertificate }),
    spf: (domain) => checkSpf(domain, { resolveTxt: deps.resolveTxt }),
    dmarc: (domain) => checkDmarc(domain, { resolveTxt: deps.resolveTxt }),
    mx: (domain) => checkMx(domain, { resolveMx: deps.resolveMx }),
  };
  const checkedAt = deps.now();
  const rows = await mapLimit(domains, 4, async (domain) => {
    const settled = await Promise.all(
      checks.map(async (check) => {
        try {
          return await runners[check](domain);
        } catch (err) {
          return { check, error: `unexpected error: ${(err && err.message) || err}` };
        }
      }),
    );
    const results = Object.fromEntries(checks.map((check, i) => [check, settled[i]]));
    return evaluateDomain(domain, results, { warnDays, failDays, now: checkedAt });
  });
  return { rows, checks, warnDays, failDays, checkedAt, failed: rows.some((r) => r.status === 'fail') };
}

const GLYPH = Object.freeze({ ok: '✔', warn: '▲', fail: '✖', unknown: '?' });
const COLOR = Object.freeze({ ok: '\x1b[32m', warn: '\x1b[33m', fail: '\x1b[31m', unknown: '\x1b[90m' });
const RESET = '\x1b[0m';

function useColor(env = process.env) {
  return Boolean(process.stdout && process.stdout.isTTY) && !env.NO_COLOR;
}

function auditLink(domains) {
  return `${AUDIT_BASE}?domains=${domains.join(',')}`;
}

function renderText(report, { color = false } = {}) {
  const lines = [];
  const stamp = report.checkedAt.toISOString().replace('T', ' ').slice(0, 16);
  lines.push(`zonewatch report card — checked ${stamp} UTC`);
  lines.push('');
  for (const row of report.rows) {
    const glyph = GLYPH[row.status];
    const head = color ? `${COLOR[row.status]}${glyph} ${row.domain}${RESET}` : `${glyph} ${row.domain}`;
    lines.push(head);
    for (const check of report.checks) {
      const cell = row.cells[check];
      if (!cell) continue;
      const mark = color ? `${COLOR[cell.level]}${GLYPH[cell.level]}${RESET}` : GLYPH[cell.level];
      lines.push(`  ${mark} ${labelFor(check).padEnd(20)}  ${cell.text}`);
    }
    for (const check of report.checks) {
      const cell = row.cells[check];
      if (cell && cell.note) lines.push(`    ↳ ${cell.note}`);
    }
    lines.push('');
  }
  lines.push(`Continuous monitoring + bulk checks (free report, no account): ${auditLink(report.rows.map((r) => r.domain))}`);
  return lines.join('\n');
}

function labelFor(check) {
  return { expiry: 'Domain registration', tls: 'TLS certificate', spf: 'SPF', dmarc: 'DMARC', mx: 'MX' }[check] || check;
}

function usage() {
  return [
    `Usage: ${PACKAGE_NAME} <domain> [more domains...] [options]`,
    '',
    `Checks each domain's registration expiry (RDAP), TLS certificate, SPF and DMARC.`,
    `Up to ${MAX_DOMAINS} domains at once.`,
    '',
    'Options:',
    '  --json              machine-readable output',
    '  --mx              also check MX records (off by default)',
    '  --warn-days N     days left that trigger a warning (default 30)',
    '  --fail-days N     days left that count as a failure (default 7)',
    '  -h, --help          show this help',
    '  -v, --version       show version',
    '',
    'Exit code is 1 when any domain fails (expired or expiring within --fail-days).',
  ].join('\n');
}

/** Entry point. Returns the process exit code. */
async function main({ argv = [], deps, log = console.log, err = console.error, env = process.env } = {}) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    if (error instanceof UsageError) {
      err(`zonewatch: ${error.message}`);
      err('Try `zonewatch --help`.');
      return 2;
    }
    throw error;
  }
  if (options.help) {
    log(usage());
    return 0;
  }
  if (options.version) {
    log(`${PACKAGE_NAME} ${require('../package.json').version}`);
    return 0;
  }
  if (options.domains.length === 0) {
    err(usage());
    return 2;
  }
  if (options.domains.length > MAX_DOMAINS) {
    err(`zonewatch: at most ${MAX_DOMAINS} domains per run (got ${options.domains.length})`);
    return 2;
  }
  const report = await checkDomains(options, deps || createDefaultDeps());
  if (options.json) {
    log(JSON.stringify(report, (key, value) => (value instanceof Date ? value.toISOString() : value)));
  } else {
    log(renderText(report, { color: useColor(env) }));
  }
  return report.failed ? 1 : 0;
}

module.exports = {
  main,
  parseArgs,
  normalizeDomain,
  checkDomains,
  createDefaultDeps,
  renderText,
  auditLink,
  usage,
  UsageError,
  MAX_DOMAINS,
  AUDIT_BASE,
};
