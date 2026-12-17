'use strict';

// Turns raw check results into levels (ok / unknown / warn / fail) plus the
// text shown in the summary. Policy, documented in the README:
//   - expiry and TLS: fail when <= fail-days left (or already expired),
//     warn when <= warn-days left.
//   - SPF and DMARC: a missing or duplicated record is a warning, never a failure.
//   - MX (opt-in): no record is a warning, never a failure; a null MX is ok.
//   - anything that could not be checked is "unknown": reported, never a failure.

const { dmarcPolicy, isNullMx } = require('./checks/dns');

const DAY_MS = 24 * 60 * 60 * 1000;
const LEVELS = Object.freeze(['ok', 'unknown', 'warn', 'fail']);
const CHECK_LABELS = Object.freeze({
  expiry: 'Domain registration',
  tls: 'TLS certificate',
  spf: 'SPF',
  dmarc: 'DMARC',
  mx: 'MX',
});

function worstLevel(levels) {
  return levels.reduce((worst, level) => (LEVELS.indexOf(level) > LEVELS.indexOf(worst) ? level : worst), 'ok');
}

/** Whole days from now until date, rounded down (negative once past). */
function daysUntil(date, now) {
  return Math.floor((date.getTime() - now.getTime()) / DAY_MS);
}

function plural(n, word) {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function evaluateDated(result, { warnDays, failDays, now }) {
  const label = CHECK_LABELS[result.check];
  if (!result.expiresAt) {
    return { level: 'unknown', text: 'unknown', note: `${label}: ${result.error || 'expiry date unavailable'}` };
  }
  const days = daysUntil(result.expiresAt, now);
  const date = result.expiresAt.toISOString().slice(0, 10);
  let when;
  if (days < 0) when = `expired ${plural(-days, 'day')} ago`;
  else if (days === 0) when = 'expires within 24 hours';
  else when = `${plural(days, 'day')} left`;

  let level = 'ok';
  if (days <= failDays) level = 'fail';
  else if (days <= warnDays) level = 'warn';

  const evaluation = { level, text: `${date} (${when})`, days, date };
  if (level !== 'ok') evaluation.note = `${label} ${days < 0 ? when : `expires ${date} (${when})`}`;
  return evaluation;
}

function evaluateTxt(result) {
  const label = CHECK_LABELS[result.check];
  if (!Array.isArray(result.records)) {
    return { level: 'unknown', text: 'unknown', note: `${label}: ${result.error || 'lookup failed'}` };
  }
  const where = result.check === 'dmarc' ? result.name : `${result.name} (TXT v=spf1)`;
  if (result.records.length === 0) {
    return { level: 'warn', text: 'missing', note: `${label}: no record found at ${where}` };
  }
  if (result.records.length > 1) {
    return {
      level: 'warn',
      text: `${result.records.length} records`,
      note: `${label}: ${result.records.length} records found at ${result.name}; there must be exactly one or receivers ignore them`,
    };
  }
  if (result.check === 'dmarc') {
    const policy = dmarcPolicy(result.records[0]);
    return { level: 'ok', text: policy ? `p=${policy}` : 'present' };
  }
  return { level: 'ok', text: 'present' };
}

function evaluateMx(result) {
  if (!Array.isArray(result.records)) {
    return { level: 'unknown', text: 'unknown', note: `MX: ${result.error || 'lookup failed'}` };
  }
  if (result.records.length === 0) {
    return { level: 'warn', text: 'missing', note: `MX: no record found at ${result.name}` };
  }
  if (isNullMx(result.records)) return { level: 'ok', text: 'null MX (accepts no mail)' };
  const [primary, ...others] = result.records;
  return { level: 'ok', text: others.length > 0 ? `${primary.exchange} (+${others.length})` : primary.exchange };
}

/**
 * Evaluate one check result.
 * @returns {{ level: string, text: string, note?: string, days?: number }}
 */
function evaluateCheck(result, options) {
  if (result.check === 'expiry' || result.check === 'tls') return evaluateDated(result, options);
  if (result.check === 'spf' || result.check === 'dmarc') return evaluateTxt(result);
  if (result.check === 'mx') return evaluateMx(result);
  throw new Error(`unknown check "${result.check}"`);
}

/** Evaluate every check for one domain and compute the row status. */
function evaluateDomain(domain, results, options) {
  const cells = {};
  for (const [check, result] of Object.entries(results)) {
    cells[check] = evaluateCheck(result, options);
  }
  return { domain, cells, status: worstLevel(Object.values(cells).map((cell) => cell.level)) };
}

module.exports = { DAY_MS, LEVELS, CHECK_LABELS, worstLevel, daysUntil, evaluateCheck, evaluateDomain };
