import asyncio
from datetime import datetime, timedelta

import boto3
import pytest
from mcp.server.context import ServerRequestContext
from mcp.server.mcpserver import Context
from moto import mock_aws

import rentals

REGION = "us-east-1"
TENANT_ROLE_ARN = "arn:aws:iam::123456789012:role/RentalsTenantRole"
ALEX = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"
SAM = "9a8b7c6d-5e4f-4321-9abc-def012345678"
CLIENT_ID = "client-1"
START = "2026-12-25T17:00:00.000Z"
GATEWAY_RESOURCE = "https://mcp.example.com/mcp"
RUNTIME_RESOURCE = "https://mcp.example.com/runtime/mcp"


def scopes(resource: str, *names: str) -> str:
    """A `scope` claim with the scopes `names` of `resource`, both rental scopes by default."""
    return " ".join(f"{resource}/{name}" for name in names or ("rentals.read", "rentals.write"))


class Clock:
    """A clock that moves one second per reading, so every write gets its own time."""

    def __init__(self, start: str = START) -> None:
        self._now = datetime.fromisoformat(start)

    def __call__(self) -> str:
        value = self._now
        self._now += timedelta(seconds=1)
        return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def caller(sub: str, client_id: str = CLIENT_ID) -> dict:
    return {"sub": sub, "client_id": client_id, "token_use": "access"}


@pytest.fixture
def aws(monkeypatch):
    """moto in place of AWS, with fake credentials, so no test can reach a real account."""
    for name in ("AWS_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    with mock_aws():
        boto3.setup_default_session()
        yield
    boto3.DEFAULT_SESSION = None


@pytest.fixture
def settings(aws) -> rentals.Settings:
    dynamodb = boto3.client("dynamodb", region_name=REGION)
    dynamodb.create_table(
        TableName="Rentals",
        KeySchema=[
            {"AttributeName": "customer", "KeyType": "HASH"},
            {"AttributeName": "rental", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "customer", "AttributeType": "S"},
            {"AttributeName": "rental", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    dynamodb.create_table(
        TableName="Unicorns",
        KeySchema=[{"AttributeName": "unicorn_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "unicorn_id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    return rentals.Settings("Rentals", "Unicorns", REGION, TENANT_ROLE_ARN)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def opener(settings, clock):
    """The real path: AssumeRole (moto) and a DynamoDB client with the session's credentials."""
    return lambda customer: rentals.open_rentals(customer, settings, clock=clock)


def table_items(table: str) -> list[dict]:
    items = boto3.resource("dynamodb", region_name=REGION).Table(table).scan()["Items"]
    return sorted(items, key=lambda item: sorted(item.items()))


def call(server, tool: str, arguments: dict, headers: dict | None = None) -> dict:
    """Calls `tool` through the SDK the way a tools/call request does: the raw parameters in
    the request context, the HTTP request with its headers, and the arguments validated."""

    class FakeRequest:
        def __init__(self, request_headers: dict | None) -> None:
            self.headers = request_headers or {}

    context = Context(
        request_context=ServerRequestContext(
            session=None,
            lifespan_context=None,
            protocol_version="2025-11-25",
            method="tools/call",
            params={"name": tool, "arguments": arguments},
            request=FakeRequest(headers),
        ),
        mcp_server=server,
    )
    result = asyncio.run(server.call_tool(tool, arguments, context))
    return result.structured_content
