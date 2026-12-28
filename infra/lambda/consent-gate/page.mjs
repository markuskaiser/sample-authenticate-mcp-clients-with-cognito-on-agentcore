// HTML of the consent gate: the consent page and short message pages. No scripts; inline styles
// only. Every value from a request, a client document or a token is escaped.

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

const IDENTITY_SCOPE_LABELS = {
  openid: 'Confirm who you are',
  email: 'Your email address',
  profile: 'Your profile (name and username)',
};

export const escapeHtml = (text) =>
  String(text).replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );

/** Whether a redirect URI points to this computer (http on a loopback host). */
export function isLoopback(redirectUri) {
  try {
    const url = new URL(redirectUri);
    return url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
  } catch {
    return false;
  }
}

/**
 * Splits a Cognito custom scope `<resource server identifier>/<scope name>` into the MCP server
 * and the scope name; identity scopes get a plain-language label.
 */
export function describeScope(scope) {
  if (IDENTITY_SCOPE_LABELS[scope]) return { label: IDENTITY_SCOPE_LABELS[scope] };
  const index = scope.lastIndexOf('/');
  if (scope.startsWith('https://') && index > 'https://'.length) {
    return { name: scope.slice(index + 1), resource: scope.slice(0, index) };
  }
  return { label: scope };
}

const STYLE = `
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;color:#16191f;line-height:1.5}
h1{font-size:1.4rem;margin-bottom:1.5rem}
dl{margin:0 0 1.5rem}dt{font-weight:600;margin-top:1rem}dd{margin:0.25rem 0 0}
.host{font-size:1.15rem;font-weight:700}
.note{background:#fff8e1;border-left:4px solid #f0ad00;padding:0.5rem 0.75rem;margin-top:0.5rem}
.muted{color:#5f6b7a;font-size:0.9rem}
ul{margin:0.25rem 0 0;padding-left:1.25rem}
code{font-size:0.9rem;word-break:break-all}
.actions{display:flex;gap:0.75rem;margin-top:2rem}
button{font-size:1rem;padding:0.6rem 1.4rem;border-radius:6px;border:1px solid #5f6b7a;background:#fff;cursor:pointer}
button.allow{background:#0b5fff;border-color:#0b5fff;color:#fff}
`;

function layout(title, content) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><style>${STYLE}</style></head><body>${content}</body></html>`;
}

/** A short page for errors and expired sign-ins. */
export function renderMessagePage(title, message) {
  return layout(title, `<h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p>`);
}

/**
 * The consent page. The redirect host is shown most prominently, because it decides where the
 * sign-in result goes; the client name is the client's own claim and is marked as such.
 *
 * @param {object} p
 * @param {string} p.clientId
 * @param {'cimd'|'dcr'} p.kind
 * @param {string|null} p.clientName
 * @param {string} p.redirectUri
 * @param {string[]} p.scopes
 * @param {string|undefined} p.email - the signed-in user's email, if known
 * @param {string} p.csrf
 * @param {string} p.decisionPath
 */
export function renderConsentPage({
  clientId,
  kind,
  clientName,
  redirectUri,
  scopes,
  email,
  csrf,
  decisionPath,
}) {
  const name = clientName ? escapeHtml(clientName) : '<em>no name given</em>';
  const origin =
    kind === 'cimd'
      ? `<dd>Published by <span class="host">${escapeHtml(new URL(clientId).host)}</span> in its client document <code>${escapeHtml(clientId)}</code>.</dd>`
      : `<dd>Registered itself at this server (dynamic client registration) as <code>${escapeHtml(clientId)}</code>. Anyone can register a client, so its name is not verified.</dd>`;

  const target = new URL(redirectUri);
  const destination = isLoopback(redirectUri)
    ? `<dd><span class="host">An application on this computer</span> <span class="muted">(${escapeHtml(target.host)})</span></dd><dd class="note">Applications on this computer can't be verified. Allow only if you started this sign-in yourself just now.</dd>`
    : `<dd>The website <span class="host">${escapeHtml(target.host)}</span></dd>`;

  const access = scopes
    .map((scope) => {
      const d = describeScope(scope);
      return d.label
        ? `<li>${escapeHtml(d.label)}</li>`
        : `<li><code>${escapeHtml(d.name)}</code> on <code>${escapeHtml(d.resource)}</code></li>`;
    })
    .join('');

  const signedIn = email
    ? `<p class="muted">Signed in as ${escapeHtml(email)}.</p>`
    : '<p class="muted">You are signed in.</p>';

  return layout(
    'Allow access?',
    `<h1>Allow this client to access your MCP servers?</h1>
<dl>
<dt>Client</dt><dd>${name} <span class="muted">(name stated by the client)</span></dd>${origin}
<dt>After you allow, the sign-in result goes to</dt>${destination}
<dt>Access</dt><dd><ul>${access}</ul></dd>
</dl>
${signedIn}
<form method="post" action="${escapeHtml(decisionPath)}">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<div class="actions"><button class="allow" type="submit" name="decision" value="allow">Allow</button><button type="submit" name="decision" value="deny">Deny</button></div>
</form>`,
  );
}
