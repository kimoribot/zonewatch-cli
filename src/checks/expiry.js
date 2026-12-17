'use strict';

// Domain registration expiry via RDAP (RFC 9083), using the IANA bootstrap
// registry (RFC 9224) to find the RDAP server responsible for each TLD.

const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
const RDAP_ACCEPT = 'application/rdap+json, application/json';

/**
 * Return the HTTPS RDAP base URLs for a domain from the IANA bootstrap file,
 * using the longest matching label suffix. Returns [] when no server is listed.
 */
function findRdapBaseUrls(bootstrap, domain) {
  if (!bootstrap || !Array.isArray(bootstrap.services)) return [];
  let best = null;
  let bestLabels = 0;
  for (const service of bootstrap.services) {
    if (!Array.isArray(service) || !Array.isArray(service[0]) || !Array.isArray(service[1])) continue;
    const [entries, urls] = service;
    for (const entry of entries) {
      const suffix = String(entry).toLowerCase().replace(/^\.+|\.+$/g, '');
      if (!suffix) continue;
      const labels = suffix.split('.').length;
      if ((domain === suffix || domain.endsWith(`.${suffix}`)) && labels > bestLabels) {
        best = urls;
        bestLabels = labels;
      }
    }
  }
  if (!best) return [];
  return best.filter((url) => typeof url === 'string' && /^https:\/\//i.test(url));
}

function rdapDomainUrl(baseUrl, domain) {
  return `${baseUrl.replace(/\/*$/, '/')}domain/${encodeURIComponent(domain)}`;
}

/** Pull the expiration date out of an RDAP domain object, or null if absent. */
function extractExpiry(rdap) {
  const events = rdap && Array.isArray(rdap.events) ? rdap.events : [];
  const event = events.find(
    (e) => e && typeof e.eventAction === 'string' && e.eventAction.toLowerCase() === 'expiration' && e.eventDate,
  );
  if (!event) return null;
  const date = new Date(event.eventDate);
  return Number.isNaN(date.getTime()) ? null : date;
}

function tldOf(domain) {
  return domain.slice(domain.lastIndexOf('.') + 1);
}

/**
 * Create an expiry checker. The IANA bootstrap file is fetched at most once
 * per checker, so one run makes a single bootstrap request.
 *
 * Results never throw: { check: 'expiry', expiresAt: Date|null, error?: string }.
 */
function createExpiryChecker({ fetchJson }) {
  let bootstrapPromise = null;
  const loadBootstrap = () => {
    if (!bootstrapPromise) bootstrapPromise = fetchJson(BOOTSTRAP_URL);
    return bootstrapPromise;
  };

  return async function checkExpiry(domain) {
    const result = (expiresAt, error) => ({ check: 'expiry', expiresAt, ...(error ? { error } : {}) });

    let bootstrap;
    try {
      bootstrap = await loadBootstrap();
    } catch (err) {
      return result(null, `could not load the IANA RDAP bootstrap (${err.message})`);
    }

    const baseUrls = findRdapBaseUrls(bootstrap, domain);
    if (baseUrls.length === 0) {
      return result(null, `no RDAP service is listed for .${tldOf(domain)}`);
    }

    let lastError = null;
    for (const baseUrl of baseUrls) {
      const url = rdapDomainUrl(baseUrl, domain);
      let rdap;
      try {
        rdap = await fetchJson(url, { accept: RDAP_ACCEPT });
      } catch (err) {
        if (err.status === 404) {
          return result(null, 'the registry has no RDAP record for this name (is it a registered domain, not a subdomain?)');
        }
        lastError = `RDAP lookup failed: ${err.message} (${url})`;
        continue;
      }
      const expiresAt = extractExpiry(rdap);
      if (!expiresAt) return result(null, `the .${tldOf(domain)} registry does not publish an expiry date over RDAP`);
      return result(expiresAt);
    }
    return result(null, lastError);
  };
}

module.exports = { BOOTSTRAP_URL, findRdapBaseUrls, rdapDomainUrl, extractExpiry, createExpiryChecker };
