// Lambda target `account` of AgentCore Gateway with show_profile. The rental tools are the MCP
// server target `rentals` on AgentCore Runtime. The gateway passes the tool arguments as the event
// and the tool name as `<target>___<tool>` in the client context. The caller comes from the
// request interceptor (`event.caller`), never from a client argument.
//
// show_profile needs the read scope of this gateway's resource (`<RESOURCE_URL>/rentals.read`) as
// a whole entry of the caller's `scope` claim. The gateway's authorizer lets a token through with
// either of its scopes, so this check is what keeps a token without the read scope out. Without
// RESOURCE_URL the tool refuses every call (fail closed). Logs carry the tool and the outcome
// word only, never a claim value.

/** Scope that each tool of this target needs, as the scope name of the resource. */
export const REQUIRED_SCOPE = { show_profile: 'rentals.read' };

/** Tool name without the `<target>___` prefix the gateway adds. */
function toolName(context) {
  const name = context?.clientContext?.custom?.bedrockAgentCoreToolName ?? '';
  const separator = name.indexOf('___');
  return separator === -1 ? name : name.slice(separator + 3);
}

function verifiedCaller(event) {
  const caller = event?.caller;
  return caller && typeof caller === 'object' ? caller : null;
}

/** Whether the space-separated `scope` claim holds `scope` as a whole entry. */
export function hasScope(caller, scope) {
  return typeof caller?.scope === 'string' && caller.scope.split(' ').includes(scope);
}

function logOutcome(tool, outcome) {
  console.log(JSON.stringify({ msg: 'tool outcome', tool, outcome }));
}

/**
 * The error result for a caller without the tool's scope, or null if the caller has it. Without
 * RESOURCE_URL the full scope is unknown, so the tool refuses.
 */
function scopeRefusal(tool, caller) {
  const resource = process.env.RESOURCE_URL;
  if (!resource) {
    logOutcome(tool, 'not_configured');
    return { error: 'the server has no RESOURCE_URL' };
  }
  const scope = `${resource}/${REQUIRED_SCOPE[tool]}`;
  if (hasScope(caller, scope)) return null;
  logOutcome(tool, 'missing_scope');
  return { error: `this tool needs the scope ${scope}` };
}

/** The signed-in user's profile as the service sees it: the claims of the verified token. */
function showProfile(event) {
  const caller = verifiedCaller(event);
  if (!caller) return { error: 'no verified caller' };
  const refusal = scopeRefusal('show_profile', caller);
  if (refusal) return refusal;
  return {
    sub: caller.sub ?? null,
    client_id: caller.client_id ?? null,
    aud: caller.aud ?? null,
    scope: caller.scope ?? null,
    token_use: caller.token_use ?? null,
    // Shows that a client-supplied user ID has no effect on the result.
    ignored_argument_user_id: event.user_id ?? null,
  };
}

export const handler = async (event, context) => {
  const tool = toolName(context);
  switch (tool) {
    case 'show_profile':
      return showProfile(event);
    default:
      return { error: `unknown tool ${JSON.stringify(tool)}` };
  }
};
