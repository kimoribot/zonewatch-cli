'use strict';

const USER_AGENT = 'zonewatch-cli/1.0';
const DEFAULT_TIMEOUT_MS = 15000;

class HttpError extends Error {
  constructor(message, { url, status } = {}) {
    super(message);
    this.name = 'HttpError';
    this.url = url;
    this.status = status;
  }
}

function isTimeout(err) {
  return Boolean(err && (err.name === 'TimeoutError' || err.name === 'AbortError'));
}

function describeFetchError(err, timeoutMs) {
  if (isTimeout(err)) return `timed out after ${Math.round(timeoutMs / 1000)}s`;
  const cause = err && err.cause;
  if (cause && (cause.code || cause.message)) return cause.code || cause.message;
  return (err && err.message) || String(err);
}

/**
 * GET a URL and parse the JSON body. Throws HttpError on network failure,
 * timeout, non-2xx status, or invalid JSON.
 */
async function fetchJson(url, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS, accept = 'application/json' } = {}) {
  let response;
  try {
    response = await fetchImpl(url, {
      headers: { accept, 'user-agent': USER_AGENT },
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new HttpError(`request failed: ${describeFetchError(err, timeoutMs)}`, { url });
  }
  if (!response.ok) {
    throw new HttpError(`HTTP ${response.status}`, { url, status: response.status });
  }
  try {
    return await response.json();
  } catch (err) {
    // The timeout also covers reading the body.
    const message = isTimeout(err)
      ? `request failed: ${describeFetchError(err, timeoutMs)}`
      : `response was not valid JSON (${describeFetchError(err, timeoutMs)})`;
    throw new HttpError(message, { url, status: response.status });
  }
}

module.exports = { HttpError, fetchJson, USER_AGENT };
