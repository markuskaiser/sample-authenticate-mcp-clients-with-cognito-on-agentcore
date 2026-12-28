"""Sample MCP server on Amazon Bedrock AgentCore Runtime: the Unicorn Rentals tools.

The same code runs on two runtimes, chosen with SERVER_MODE:

- `direct` (default), the route `/runtime/mcp` without AgentCore Gateway. AgentCore Runtime
  checks the bearer token before the request reaches this code (customJWTAuthorizer: issuer,
  audience, scope) and forwards the Authorization header because it is on the request header
  allowlist. The server reads the caller from the token, never from tool arguments. Tools:
  list_unicorns, rent_unicorn, return_unicorn and show_profile.
- `gateway-target`, the MCP server target `rentals` behind AgentCore Gateway. The runtime
  accepts only IAM (SigV4) calls, and its resource-based policy denies every principal but the
  gateway's role. The gateway's request interceptor verifies the user's token and writes the
  caller into the `caller` argument; the server reads it from there. Trusting that argument is
  safe only because nobody but the gateway can reach this runtime. Tools: list_unicorns,
  rent_unicorn and return_unicorn; show_profile is the gateway's Lambda target `account`.

Either way the caller's `sub` decides whose rentals a tool touches (rentals.py): no tool takes
a customer argument, and IAM limits each call to that customer's items. The caller's `scope`
decides what an agent may do: list_unicorns and show_profile need `<RESOURCE_URL>/rentals.read`,
rent_unicorn and return_unicorn `<RESOURCE_URL>/rentals.write`, each a whole entry of the claim.
The JWT authorizer lets a token through with either scope, so this check is the only one per
tool. RESOURCE_URL is the runtime's resource on the direct route and the gateway's behind it;
without it every tool refuses (fail closed).

Logs contain header names, claim names and outcome words, never values.

In `direct` mode the token is decoded, not verified again: the runtime has verified it. A
production server should verify it against the user pool's JWKS as defense in depth.
"""

import base64
import json
import logging
import os
from collections.abc import Callable, Mapping
from typing import Annotated, Any

from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.types import ToolAnnotations
from pydantic import Field
from starlette.requests import Request
from starlette.responses import JSONResponse

import rentals

log = logging.getLogger("mcp_server")

DIRECT = "direct"
GATEWAY_TARGET = "gateway-target"
SERVER_MODES = (DIRECT, GATEWAY_TARGET)
# Tool argument that AgentCore Gateway's request interceptor owns (infra/lambda/interceptor).
CALLER_ARGUMENT = "caller"

INSTRUCTIONS = {
    DIRECT: (
        "Unicorn Rentals on AgentCore Runtime: list_unicorns shows your rentals, rent_unicorn "
        "and return_unicorn rent and return unicorns for the signed-in customer, show_profile "
        "shows the signed-in caller."
    ),
    GATEWAY_TARGET: (
        "Unicorn Rentals behind AgentCore Gateway: list_unicorns shows your rentals, "
        "rent_unicorn and return_unicorn rent and return unicorns for the signed-in customer."
    ),
}
UnicornId = Annotated[
    str,
    Field(
        description="The unicorn: "
        + ", ".join(f"{unicorn_id} {name}" for unicorn_id, name in rentals.CATALOG.items())
        + "."
    ),
]
MISSING_CALLER = {
    DIRECT: {"error": "no access token reached the server"},
    GATEWAY_TARGET: {"error": "no verified caller"},
}
READ_SCOPE = "rentals.read"
WRITE_SCOPE = "rentals.write"
# Neither scope implies the other.
REQUIRED_SCOPE = {
    "list_unicorns": READ_SCOPE,
    "show_profile": READ_SCOPE,
    "rent_unicorn": WRITE_SCOPE,
    "return_unicorn": WRITE_SCOPE,
}
NOT_CONFIGURED = {"error": "the server has no RESOURCE_URL"}


def server_mode() -> str:
    """SERVER_MODE, `direct` by default. Unknown values stop the server (fail closed)."""
    mode = os.environ.get("SERVER_MODE", DIRECT)
    if mode not in SERVER_MODES:
        raise ValueError(f"SERVER_MODE must be one of {', '.join(SERVER_MODES)}, not {mode!r}")
    return mode


def resource_url() -> str | None:
    """RESOURCE_URL, the MCP resource whose scopes the tools check, or None if unset."""
    return os.environ.get("RESOURCE_URL") or None


def has_scope(caller: Mapping[str, Any], scope: str) -> bool:
    """Whether the caller's space-separated `scope` claim holds `scope` as a whole entry."""
    granted = caller.get("scope")
    return isinstance(granted, str) and scope in granted.split(" ")


def bearer_claims(headers: Mapping[str, str] | None) -> dict[str, Any] | None:
    """Claims of the bearer token in `headers`, or None without a readable token."""
    auth = next(
        (value for name, value in (headers or {}).items() if name.lower() == "authorization"),
        "",
    )
    if not auth.startswith("Bearer "):
        return None
    parts = auth[len("Bearer ") :].split(".")
    if len(parts) != 3:
        return None
    try:
        payload = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        claims = json.loads(payload)
    except (ValueError, json.JSONDecodeError):
        return None
    return claims if isinstance(claims, dict) else None


def interceptor_caller(params: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The caller that the gateway's request interceptor wrote into the tool arguments, or None.

    The tools don't declare the argument, so it stays out of their input schema; the MCP SDK
    ignores undeclared arguments, and the raw request parameters still carry it.
    """
    arguments = (params or {}).get("arguments")
    caller = arguments.get(CALLER_ARGUMENT) if isinstance(arguments, Mapping) else None
    if not isinstance(caller, Mapping) or not isinstance(caller.get("sub"), str):
        return None
    return dict(caller)


def request_params(ctx: Context) -> Mapping[str, Any] | None:
    """Raw parameters of the current request, or None outside a request."""
    try:
        return ctx.request_context.params
    except ValueError:
        return None


def log_request(
    tool: str, mode: str, headers: Mapping[str, str] | None, caller: dict[str, Any] | None
) -> None:
    log.info(
        json.dumps(
            {
                "msg": "tool call",
                "tool": tool,
                "mode": mode,
                "headerNames": sorted(name.lower() for name in (headers or {})),
                "hasCaller": caller is not None,
                "claimNames": sorted(caller or {}),
            }
        )
    )


def tool_caller(ctx: Context, mode: str, tool: str) -> dict[str, Any] | None:
    """The verified caller: the token's claims (`direct`) or the interceptor's argument
    (`gateway-target`). Never both: on the direct route, an argument proves nothing."""
    if mode == GATEWAY_TARGET:
        caller = interceptor_caller(request_params(ctx))
    else:
        caller = bearer_claims(ctx.headers)
    log_request(tool, mode, ctx.headers, caller)
    return caller


def log_outcome(tool: str, mode: str, outcome: str, extra: Mapping[str, Any] | None = None) -> None:
    log.info(
        json.dumps(
            {"msg": "tool outcome", "tool": tool, "mode": mode, "outcome": outcome}
            | dict(extra or {})
        )
    )


def scope_refusal(
    caller: Mapping[str, Any], mode: str, tool: str, resource: str | None
) -> dict[str, Any] | None:
    """The error result if the caller's token lacks the scope of `resource` that `tool` needs,
    None if it has it. Runs right after the caller check, so a refused call makes no AWS call."""
    if not resource:
        log_outcome(tool, mode, "not_configured")
        return NOT_CONFIGURED
    scope = f"{resource}/{REQUIRED_SCOPE[tool]}"
    if not has_scope(caller, scope):
        log_outcome(tool, mode, "missing_scope")
        return {"error": f"this tool needs the scope {scope}"}
    return None


def profile_result(claims: dict[str, Any] | None, user_id: str | None) -> dict[str, Any]:
    """The caller taken from the access token; `user_id` is reported but never trusted."""
    if claims is None:
        return MISSING_CALLER[DIRECT]
    return {
        "sub": claims.get("sub"),
        "client_id": claims.get("client_id"),
        "aud": claims.get("aud"),
        "scope": claims.get("scope"),
        "token_use": claims.get("token_use"),
        "ignored_argument_user_id": user_id,
    }


def rental_result(
    ctx: Context,
    mode: str,
    resource: str | None,
    tool: str,
    action: Callable[[Mapping[str, Any]], rentals.Outcome],
) -> dict[str, Any]:
    """Runs a rental `action` for the verified caller with the tool's scope and logs its
    outcome word."""
    caller = tool_caller(ctx, mode, tool)
    if caller is None:
        return MISSING_CALLER[mode]
    error = scope_refusal(caller, mode, tool, resource)
    if error is not None:
        return error
    outcome = action(caller)
    log_outcome(tool, mode, outcome.name, outcome.log)
    return outcome.result


def server_host() -> str:
    """Loopback by default. AgentCore Runtime sets MCP_HOST=0.0.0.0: its contract expects
    0.0.0.0:8000/mcp inside the microVM, which publishes no port itself."""
    return os.environ.get("MCP_HOST", "127.0.0.1")


def build_server(
    mode: str, opener: rentals.Opener = rentals.open_from_env, resource: str | None = None
) -> MCPServer:
    """The MCP server for `mode`: the rental tools always, show_profile only on the direct route.
    `opener` gives the rentals of one customer (tests pass one backed by moto). `resource` is the
    MCP resource whose scopes the tools check, RESOURCE_URL by default."""
    resource = resource if resource is not None else resource_url()
    server = MCPServer("agentcore-auth-runtime", instructions=INSTRUCTIONS[mode])

    # Annotations are hints for clients, such as Claude, which tools only read and which change
    # state.
    @server.tool(
        title="List unicorns",
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def list_unicorns(ctx: Context) -> dict[str, Any]:
        """Lists your rentals, returned or not, newest first, with the times of rental and
        return. Changes nothing."""
        return rental_result(
            ctx, mode, resource, "list_unicorns", lambda caller: rentals.history(caller, opener)
        )

    @server.tool(
        title="Rent a unicorn",
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
        ),
    )
    def rent_unicorn(ctx: Context, unicorn_id: UnicornId) -> dict[str, Any]:
        """Rents a unicorn for you, the signed-in customer. A unicorn has one renter at a
        time."""
        return rental_result(
            ctx,
            mode,
            resource,
            "rent_unicorn",
            lambda caller: rentals.rent(caller, unicorn_id, opener),
        )

    @server.tool(
        title="Return a unicorn",
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False
        ),
    )
    def return_unicorn(ctx: Context, unicorn_id: UnicornId) -> dict[str, Any]:
        """Returns a unicorn that you rent."""
        return rental_result(
            ctx,
            mode,
            resource,
            "return_unicorn",
            lambda caller: rentals.give_back(caller, unicorn_id, opener),
        )

    if mode == DIRECT:

        @server.tool(
            title="Show my profile",
            annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
        )
        def show_profile(ctx: Context, user_id: str | None = None) -> dict[str, Any]:
            """Shows the signed-in user's profile from the verified token. Changes nothing.

            `user_id` exists only to test spoofing: the server ignores it and reports it next to
            the caller taken from the access token.
            """
            caller = tool_caller(ctx, mode, "show_profile")
            if caller is None:
                return MISSING_CALLER[DIRECT]
            error = scope_refusal(caller, mode, "show_profile", resource)
            return error if error is not None else profile_result(caller, user_id)

    @server.custom_route("/ping", methods=["GET"])
    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "Healthy"})

    return server


mcp = build_server(server_mode())

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    mcp.run(transport="streamable-http", host=server_host(), port=8000, stateless_http=True)
