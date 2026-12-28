// Redirect URI allowlist for the DCR guard and the consent gate. Allowed:
// - http://localhost, http://127.0.0.1 and http://[::1] with any port and any path;
// - https URIs whose host (host name, plus the port if it isn't 443) is one of trustedHosts,
//   with any path and without a fragment (context key trustedRedirectHosts; default none);
// - URIs that match one entry of extraExactUris on scheme, host and path.
// https on loopback is not accepted. An empty or missing callback list counts as not allowed.
//
// infra/lambda/consent-gate/allowlist.mjs is an identical copy, because each function is
// packaged from its own directory; a test keeps the two files the same.

/** Loopback hostnames accepted with the http scheme, any port and any path. */
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Returns true if the URI is allowed as a redirect URI.
 * Rejects URIs that have userinfo (username or password), that cannot be parsed, or that use
 * https on a loopback host.
 *
 * @param {string} uri
 * @param {string[]} extraExactUris
 * @param {string[]} trustedHosts - lowercase hosts such as `app.example.com` or
 *   `app.example.com:8443`
 * @returns {boolean}
 */
export function isAllowedRedirectUri(uri, extraExactUris = [], trustedHosts = []) {
  let parsed;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }

  // Reject userinfo.
  if (parsed.username !== '' || parsed.password !== '') return false;

  // Loopback: http only, any port, any path.
  if (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname)) {
    return true;
  }

  // Trusted hosts: https only, any path, no fragment. URL.host is lowercase and omits port 443.
  if (parsed.protocol === 'https:' && parsed.hash === '' && trustedHosts.includes(parsed.host)) {
    return true;
  }

  // Extra exact URIs: compare scheme (protocol), host (hostname + port) and path (pathname).
  for (const extra of extraExactUris) {
    let parsedExtra;
    try {
      parsedExtra = new URL(extra);
    } catch {
      continue;
    }
    if (
      parsed.protocol === parsedExtra.protocol &&
      parsed.host === parsedExtra.host &&
      parsed.pathname === parsedExtra.pathname
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Returns true if every URL in the list is allowed. An empty or missing list returns false.
 *
 * @param {string[]} urls
 * @param {string[]} extraExactUris
 * @param {string[]} trustedHosts
 * @returns {boolean}
 */
export function allCallbacksAllowed(urls, extraExactUris = [], trustedHosts = []) {
  if (!Array.isArray(urls) || urls.length === 0) return false;
  return urls.every((url) => isAllowedRedirectUri(url, extraExactUris, trustedHosts));
}
