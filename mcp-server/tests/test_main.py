import asyncio
import base64
import json
import logging

import pytest
from conftest import ALEX, GATEWAY_RESOURCE, RUNTIME_RESOURCE, SAM, call, scopes

import main
from main import (
    DIRECT,
    GATEWAY_TARGET,
    bearer_claims,
    build_server,
    has_scope,
    interceptor_caller,
    profile_result,
    resource_url,
    server_host,
    server_mode,
)

AUD = RUNTIME_RESOURCE
CALLER = {
    "sub": ALEX,
    "client_id": "client-1",
    "aud": GATEWAY_RESOURCE,
    "scope": scopes(GATEWAY_RESOURCE),
    "token_use": "access",
}
RESOURCE = {DIRECT: RUNTIME_RESOURCE, GATEWAY_TARGET: GATEWAY_RESOURCE}
TOOLS = {
    DIRECT: ["list_unicorns", "rent_unicorn", "return_unicorn", "show_profile"],
    GATEWAY_TARGET: ["list_unicorns", "rent_unicorn", "return_unicorn"],
}


def token(claims: dict) -> str:
    def part(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return f"{part({'alg': 'RS256'})}.{part(claims)}.signature"


def tool_names(server) -> list[str]:
    return sorted(tool.name for tool in asyncio.run(server.list_tools()))


def never(customer: str):
    raise AssertionError("no AWS call expected")


def bearer(sub: str, scope: str | None = None) -> dict:
    claims = {"sub": sub, "client_id": "client-1", "aud": AUD, "scope": scope or scopes(AUD)}
    return {"authorization": f"Bearer {token(claims)}"}


def call_as(server, mode: str, tool: str, scope: str | None, sub: str = ALEX) -> dict:
    """Calls `tool` as `sub` with the `scope` claim (none if None), the way `mode` gets it:
    a bearer token on the direct route, the interceptor's argument behind the gateway."""
    claims = {"sub": sub, "client_id": "client-1", "aud": RESOURCE[mode], "token_use": "access"}
    if scope is not None:
        claims["scope"] = scope
    arguments = {} if tool == "list_unicorns" else {"unicorn_id": "u-1"}
    if mode == DIRECT:
        return call(server, tool, arguments, {"authorization": f"Bearer {token(claims)}"})
    return call(server, tool, {**arguments, "caller": claims})


def test_reads_the_claims_of_a_bearer_token_in_any_header_case():
    claims = {"sub": "user-1", "aud": AUD}
    assert bearer_claims({"authorization": f"Bearer {token(claims)}"}) == claims
    assert bearer_claims({"Authorization": f"Bearer {token(claims)}"}) == claims


def test_returns_none_without_a_readable_bearer_token():
    assert bearer_claims(None) is None
    assert bearer_claims({}) is None
    assert bearer_claims({"authorization": "Basic abc"}) is None
    assert bearer_claims({"authorization": "Bearer not-a-jwt"}) is None
    assert bearer_claims({"authorization": "Bearer a.%%%.c"}) is None


def test_reads_the_interceptor_caller_only_as_an_object_with_a_sub():
    assert interceptor_caller({"arguments": {"caller": CALLER}}) == CALLER
    assert interceptor_caller(None) is None
    assert interceptor_caller({}) is None
    assert interceptor_caller({"arguments": None}) is None
    assert interceptor_caller({"arguments": {"caller": "user-1"}}) is None
    assert interceptor_caller({"arguments": {"caller": {"client_id": "client-1"}}}) is None
    assert interceptor_caller({"arguments": {"caller": {"sub": 7}}}) is None


def test_show_profile_takes_the_caller_from_the_token_and_ignores_a_spoofed_user_id():
    claims = {
        "sub": "user-1",
        "client_id": "client-1",
        "aud": AUD,
        "scope": scopes(AUD),
        "token_use": "access",
    }
    result = profile_result(claims, "someone-else")
    assert result == {**claims, "ignored_argument_user_id": "someone-else"}


def test_show_profile_without_a_token_returns_an_error():
    assert profile_result(None, None) == {"error": "no access token reached the server"}


def test_server_binds_loopback_unless_mcp_host_is_set(monkeypatch):
    monkeypatch.delenv("MCP_HOST", raising=False)
    assert server_host() == "127.0.0.1"
    # No bind: the test only checks that an explicit MCP_HOST overrides the loopback default.
    monkeypatch.setenv("MCP_HOST", "0.0.0.0")  # nosec B104
    assert server_host() == "0.0.0.0"  # nosec B104


def test_server_mode_is_direct_by_default_and_refuses_unknown_values(monkeypatch):
    monkeypatch.delenv("SERVER_MODE", raising=False)
    assert server_mode() == DIRECT
    monkeypatch.setenv("SERVER_MODE", GATEWAY_TARGET)
    assert server_mode() == GATEWAY_TARGET
    monkeypatch.setenv("SERVER_MODE", "gateway")
    with pytest.raises(ValueError, match="SERVER_MODE"):
        server_mode()


def test_without_a_caller_the_rental_tools_make_no_aws_call():
    for mode, error in [
        (DIRECT, {"error": "no access token reached the server"}),
        (GATEWAY_TARGET, {"error": "no verified caller"}),
    ]:
        server = build_server(mode, never)
        for tool in ["list_unicorns", "rent_unicorn", "return_unicorn"]:
            assert call(server, tool, {"unicorn_id": "u-1"}) == error, (mode, tool)


def test_the_direct_route_offers_four_tools():
    assert tool_names(main.mcp) == tool_names(build_server(DIRECT))
    assert tool_names(build_server(DIRECT)) == [
        "list_unicorns",
        "rent_unicorn",
        "return_unicorn",
        "show_profile",
    ]


def test_the_gateway_target_offers_the_rental_tools_without_show_profile():
    # show_profile is the gateway's Lambda target `account`; a second copy would appear as
    # rentals___show_profile.
    assert tool_names(build_server(GATEWAY_TARGET)) == [
        "list_unicorns",
        "rent_unicorn",
        "return_unicorn",
    ]


def test_direct_tools_take_the_caller_from_the_token_and_ignore_a_caller_argument(opener):
    server = build_server(DIRECT, opener, RUNTIME_RESOURCE)
    spoofed = {"unicorn_id": "u-1", "caller": {"sub": SAM}}
    rented = call(server, "rent_unicorn", spoofed, bearer(ALEX))
    assert (rented["status"], rented["caller"]) == ("rented", ALEX)
    assert call(server, "list_unicorns", spoofed, bearer(SAM)) == {"caller": SAM, "rentals": []}
    assert call(server, "return_unicorn", spoofed, bearer(SAM)) == {
        "error": "you have no active rental of u-1"
    }
    assert call(server, "return_unicorn", spoofed, bearer(ALEX))["status"] == "returned"
    listed = call(server, "list_unicorns", spoofed, bearer(ALEX))
    assert [entry["unicorn_id"] for entry in listed["rentals"]] == ["u-1"]
    assert listed["rentals"][0]["rented_via"] == "client-1"
    profile = call(server, "show_profile", {"user_id": SAM, "caller": CALLER}, bearer(ALEX))
    assert profile["sub"] == ALEX
    assert profile["ignored_argument_user_id"] == SAM


def test_gateway_target_tools_take_the_caller_from_the_interceptor_argument(opener):
    server = build_server(GATEWAY_TARGET, opener, GATEWAY_RESOURCE)
    # A bearer token on this route proves nothing: only the gateway's IAM role reaches it.
    headers = bearer(SAM)
    rented = call(server, "rent_unicorn", {"unicorn_id": "u-1", "caller": CALLER}, headers)
    assert (rented["status"], rented["caller"]) == ("rented", ALEX)
    sam = {"sub": SAM, "scope": scopes(GATEWAY_RESOURCE)}
    assert call(server, "rent_unicorn", {"unicorn_id": "u-1", "caller": sam}) == {
        "error": "u-1 is not available"
    }
    listed = call(server, "list_unicorns", {"caller": CALLER}, headers)
    assert (listed["caller"], len(listed["rentals"])) == (ALEX, 1)


def test_the_log_names_tool_mode_and_outcome_but_no_subject(opener, caplog):
    caplog.set_level(logging.INFO, logger="mcp_server")
    server = build_server(DIRECT, opener, RUNTIME_RESOURCE)
    call(server, "rent_unicorn", {"unicorn_id": "u-1"}, bearer(ALEX))
    call(server, "rent_unicorn", {"unicorn_id": "u-1"}, bearer(SAM))
    call(server, "rent_unicorn", {"unicorn_id": "u-2"}, bearer(SAM, scopes(AUD, "rentals.read")))
    outcomes = [
        json.loads(record.getMessage())
        for record in caplog.records
        if json.loads(record.getMessage())["msg"] == "tool outcome"
    ]
    assert outcomes == [
        {"msg": "tool outcome", "tool": "rent_unicorn", "mode": DIRECT, "outcome": "rented"},
        {"msg": "tool outcome", "tool": "rent_unicorn", "mode": DIRECT, "outcome": "not_available"},
        {"msg": "tool outcome", "tool": "rent_unicorn", "mode": DIRECT, "outcome": "missing_scope"},
    ]
    for record in caplog.records:
        assert ALEX not in record.getMessage() and SAM not in record.getMessage()
        assert "client-1" not in record.getMessage()


def test_the_rental_tools_take_only_a_unicorn_id():
    for mode in main.SERVER_MODES:
        tools = {tool.name: tool for tool in asyncio.run(build_server(mode).list_tools())}
        assert tools["list_unicorns"].input_schema.get("properties", {}) == {}
        for name in ["rent_unicorn", "return_unicorn"]:
            schema = tools[name].input_schema
            assert list(schema["properties"]) == ["unicorn_id"], (mode, name)
            assert schema["required"] == ["unicorn_id"]
            assert schema["properties"]["unicorn_id"]["description"] == (
                "The unicorn: u-1 Sparkle, u-2 Nimbus, u-3 Stardust, u-4 Moonbeam, u-5 Comet."
            )


def test_the_caller_argument_stays_out_of_the_input_schemas():
    for mode in main.SERVER_MODES:
        for tool in asyncio.run(build_server(mode).list_tools()):
            assert "caller" not in json.dumps(tool.input_schema), (mode, tool.name)


def test_the_tools_carry_titles_and_annotations():
    tools = {tool.name: tool for tool in asyncio.run(build_server(DIRECT).list_tools())}
    hints = {
        name: tool.model_dump(by_alias=True, exclude_none=True)["annotations"]
        for name, tool in tools.items()
    }
    assert hints["list_unicorns"]["readOnlyHint"] is True
    assert hints["show_profile"]["readOnlyHint"] is True
    assert hints["rent_unicorn"] == {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False,
    }
    assert hints["return_unicorn"]["idempotentHint"] is True
    assert tools["rent_unicorn"].title == "Rent a unicorn"


def test_resource_url_comes_from_the_environment(monkeypatch):
    monkeypatch.setenv("RESOURCE_URL", GATEWAY_RESOURCE)
    assert resource_url() == GATEWAY_RESOURCE
    monkeypatch.setenv("RESOURCE_URL", "")
    assert resource_url() is None
    monkeypatch.delenv("RESOURCE_URL")
    assert resource_url() is None


def test_a_scope_counts_only_as_a_whole_entry_of_the_claim():
    read = f"{GATEWAY_RESOURCE}/rentals.read"
    assert has_scope({"scope": f"openid {read} email"}, read)
    assert not has_scope({"scope": f"{read}-admin"}, read)
    assert not has_scope({"scope": f"x{read}"}, read)
    assert not has_scope({"scope": "rentals.read"}, read)
    assert not has_scope({"scope": [read]}, read)
    assert not has_scope({}, read)


@pytest.mark.parametrize("mode", main.SERVER_MODES)
def test_each_tool_runs_with_its_own_scope_alone(mode, opener):
    server = build_server(mode, opener, RESOURCE[mode])
    for tool in TOOLS[mode]:
        result = call_as(server, mode, tool, scopes(RESOURCE[mode], main.REQUIRED_SCOPE[tool]))
        assert "error" not in result or result["error"].startswith("you have no"), (tool, result)


@pytest.mark.parametrize("mode", main.SERVER_MODES)
def test_each_tool_refuses_a_token_without_its_scope_and_makes_no_aws_call(mode):
    resource = RESOURCE[mode]
    other = RESOURCE[DIRECT if mode == GATEWAY_TARGET else GATEWAY_TARGET]
    server = build_server(mode, never, resource)
    for tool in TOOLS[mode]:
        needed = main.REQUIRED_SCOPE[tool]
        other_name = "rentals.write" if needed == "rentals.read" else "rentals.read"
        refusals = {
            "the other scope": scopes(resource, other_name),
            "no scope claim": None,
            "an empty scope claim": "",
            "the same scope of the other resource": scopes(other, needed),
            "a longer name that starts with the scope": f"{resource}/{needed}-admin",
            "the scope name without the resource": needed,
            "only the identity scopes": "openid email profile",
        }
        for why, scope in refusals.items():
            assert call_as(server, mode, tool, scope) == {
                "error": f"this tool needs the scope {resource}/{needed}"
            }, (tool, why)


def test_a_missing_scope_is_logged_as_an_outcome_without_identifying_values(caplog):
    caplog.set_level(logging.INFO, logger="mcp_server")
    for mode in main.SERVER_MODES:
        call_as(build_server(mode, never, RESOURCE[mode]), mode, "rent_unicorn", "")
    outcomes = [
        json.loads(record.getMessage())
        for record in caplog.records
        if json.loads(record.getMessage())["msg"] == "tool outcome"
    ]
    assert outcomes == [
        {"msg": "tool outcome", "tool": "rent_unicorn", "mode": mode, "outcome": "missing_scope"}
        for mode in main.SERVER_MODES
    ]
    for record in caplog.records:
        assert ALEX not in record.getMessage() and "client-1" not in record.getMessage()


@pytest.mark.parametrize("mode", main.SERVER_MODES)
def test_without_resource_url_every_tool_refuses(mode, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger="mcp_server")
    monkeypatch.delenv("RESOURCE_URL", raising=False)
    server = build_server(mode, never)
    for tool in TOOLS[mode]:
        assert call_as(server, mode, tool, scopes(RESOURCE[mode])) == main.NOT_CONFIGURED, tool
    assert {json.loads(record.getMessage()).get("outcome") for record in caplog.records} >= {
        "not_configured"
    }
