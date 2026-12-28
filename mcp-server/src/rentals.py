"""Rentals of the Unicorn Rentals tools, one customer at a time.

The customer is the verified caller's `sub` and nothing else. No tool argument reaches the
partition key: `CustomerRentals` takes the customer in its constructor, and none of its methods
takes one. IAM enforces the same boundary a second time. Each call assumes the tenant role with
the session tag `customer=<sub>`, and the role's policy allows only items of `Rentals` whose
partition key equals that tag (infra/lib/runtime-stack.ts).

Two tables:

- `Rentals`, customer data: partition key `customer` (the `sub`), sort key `rental`
  (`<unicorn_id>#<rented_at>`). Every rental, never deleted.
- `Unicorns`, shared stock: partition key `unicorn_id`, one lock item per unicorn rented right
  now. The server writes locks with conditions and never reads them, so no result tells one
  customer anything about another.

Each call returns an `Outcome`: the tool's result (refusals carry `error`) and, for the log, a
word from `OUTCOMES` with error codes, never an identifying value.
"""

import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError

CATALOG = {
    "u-1": "Sparkle",
    "u-2": "Nimbus",
    "u-3": "Stardust",
    "u-4": "Moonbeam",
    "u-5": "Comet",
}
# Cognito subjects are UUIDs. The pattern also keeps the value a valid session tag value and
# leaves no room for the `#` that separates the parts of a sort key.
SUBJECT = re.compile(r"[A-Za-z0-9-]{1,128}")
TENANT_TAG = "customer"
SESSION_NAME = "unicorn-rentals"
SESSION_SECONDS = 900  # the shortest session STS issues
CONDITION_FAILED = "ConditionalCheckFailed"
# Transactions take expression strings: boto3's condition builders put the names and values
# they generate on the request, not on the transaction's items, and the request fails.
LOCK_IS_FREE = "attribute_not_exists(unicorn_id)"
RENTAL_IS_NEW = "attribute_not_exists(customer)"
RENTAL_IS_ACTIVE = "attribute_exists(customer) AND attribute_not_exists(returned_at)"
LOCK_IS_THIS_RENTAL = "holder = :holder AND rented_at = :rented_at"
OUTCOMES = (
    "rented",
    "already_rented",
    "not_available",
    "returned",
    "no_active_rental",
    "listed",
    "unknown_unicorn",
    "invalid_caller",
    "store_error",
)
ENVIRONMENT = {
    "rentals_table": "RENTALS_TABLE",
    "unicorns_table": "UNICORNS_TABLE",
    "region": "RENTALS_REGION",
    "tenant_role_arn": "RENTALS_TENANT_ROLE_ARN",
}


class NotConfigured(Exception):
    """An environment variable of the rental store is unset: no store, no fallback."""


@dataclass(frozen=True)
class Outcome:
    name: str  # one of OUTCOMES
    result: dict[str, Any]
    log: dict[str, Any] = field(default_factory=dict)  # error codes for the log line only

    def __post_init__(self) -> None:
        if self.name not in OUTCOMES:
            raise ValueError(f"unknown outcome {self.name!r}")


@dataclass(frozen=True)
class Settings:
    rentals_table: str
    unicorns_table: str
    region: str
    tenant_role_arn: str

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "Settings":
        values = {name: env.get(variable, "") for name, variable in ENVIRONMENT.items()}
        missing = sorted(ENVIRONMENT[name] for name, value in values.items() if not value)
        if missing:
            raise NotConfigured(", ".join(missing))
        return cls(**values)


def utc_now() -> str:
    """UTC with milliseconds, such as 2026-12-25T17:00:00.123Z; sorts in time order."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def customer_of(caller: Mapping[str, Any]) -> str | None:
    """The caller's `sub` if it is usable as a partition key and session tag, else None."""
    sub = caller.get("sub")
    return sub if isinstance(sub, str) and SUBJECT.fullmatch(sub) else None


def require_subject(customer: str) -> None:
    if not SUBJECT.fullmatch(customer):
        raise ValueError("customer must be a validated subject")


def cancellation_codes(error: ClientError) -> list[str]:
    """One code per item of a canceled transaction, in the order of its items."""
    return [reason.get("Code", "") for reason in error.response.get("CancellationReasons", [])]


def rental_entry(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "unicorn_id": item["unicorn_id"],
        "name": CATALOG.get(item["unicorn_id"]),
        "rented_at": item["rented_at"],
        "returned_at": item.get("returned_at"),
        "rented_via": item.get("rented_via"),
    }


def no_active_rental(unicorn_id: str, log: dict[str, Any] | None = None) -> Outcome:
    return Outcome(
        "no_active_rental", {"error": f"you have no active rental of {unicorn_id}"}, log or {}
    )


def store_error(log: dict[str, Any]) -> Outcome:
    return Outcome("store_error", {"error": "rental store unavailable"}, log)


class CustomerRentals:
    """The rentals of one customer, fixed at construction. No method takes a customer."""

    def __init__(
        self,
        customer: str,
        client: Any,
        settings: Settings,
        clock: Callable[[], str] | None = None,
    ) -> None:
        require_subject(customer)
        self._customer = customer
        self._client = client  # DynamoDB client of a boto3 resource: plain Python values
        self._rentals = settings.rentals_table
        self._unicorns = settings.unicorns_table
        self._clock = clock or utc_now

    def active_rental(self, unicorn_id: str) -> dict[str, Any] | None:
        """The customer's newest rental of `unicorn_id`, if not returned yet. A unicorn has one
        lock, so at most one rental of it is active, and only the newest can be."""
        items = self._client.query(
            TableName=self._rentals,
            KeyConditionExpression=Key("customer").eq(self._customer)
            & Key("rental").begins_with(f"{unicorn_id}#"),
            ScanIndexForward=False,
            Limit=1,
            ConsistentRead=True,
        )["Items"]
        return items[0] if items and "returned_at" not in items[0] else None

    def rent(self, unicorn_id: str, client_id: Any) -> Outcome:
        """Takes the unicorn's lock and records the rental in one transaction."""
        now = self._clock()
        rental = {
            "customer": self._customer,
            "rental": f"{unicorn_id}#{now}",
            "unicorn_id": unicorn_id,
            "rented_at": now,
        }
        if isinstance(client_id, str):
            rental["rented_via"] = client_id
        lock = {"unicorn_id": unicorn_id, "holder": self._customer, "rented_at": now}
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Put": {
                            "TableName": self._unicorns,
                            "Item": lock,
                            "ConditionExpression": LOCK_IS_FREE,
                        }
                    },
                    {
                        "Put": {
                            "TableName": self._rentals,
                            "Item": rental,
                            "ConditionExpression": RENTAL_IS_NEW,
                        }
                    },
                ]
            )
        except self._client.exceptions.TransactionCanceledException as error:
            codes = cancellation_codes(error)
            if codes[:1] != [CONDITION_FAILED]:
                # Same millisecond as an earlier rental of this unicorn, or a conflict.
                return store_error({"cancellationReasons": codes})
            # The lock is taken. The answer comes from the caller's own rentals, never from
            # the lock, so it tells nothing about who holds the unicorn.
            if self.active_rental(unicorn_id) is not None:
                return Outcome("already_rented", {"error": f"you already rent {unicorn_id}"})
            return Outcome("not_available", {"error": f"{unicorn_id} is not available"})
        return Outcome(
            "rented",
            {
                "status": "rented",
                "unicorn_id": unicorn_id,
                "name": CATALOG[unicorn_id],
                "rented_at": now,
                "caller": self._customer,
            },
        )

    def give_back(self, unicorn_id: str) -> Outcome:
        """Marks the customer's active rental returned and releases the lock in one
        transaction. The lock goes only if this customer holds it for this rental."""
        active = self.active_rental(unicorn_id)
        if active is None:
            return no_active_rental(unicorn_id)
        now = self._clock()
        try:
            self._client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._rentals,
                            "Key": {"customer": self._customer, "rental": active["rental"]},
                            "UpdateExpression": "SET returned_at = :returned_at",
                            "ExpressionAttributeValues": {":returned_at": now},
                            "ConditionExpression": RENTAL_IS_ACTIVE,
                        }
                    },
                    {
                        "Delete": {
                            "TableName": self._unicorns,
                            "Key": {"unicorn_id": unicorn_id},
                            "ConditionExpression": LOCK_IS_THIS_RENTAL,
                            "ExpressionAttributeValues": {
                                ":holder": self._customer,
                                ":rented_at": active["rented_at"],
                            },
                        }
                    },
                ]
            )
        except self._client.exceptions.TransactionCanceledException as error:
            codes = cancellation_codes(error)
            if CONDITION_FAILED in codes and set(codes) <= {CONDITION_FAILED, "None"}:
                # A concurrent return got there first.
                return no_active_rental(unicorn_id, {"cancellationReasons": codes})
            return store_error({"cancellationReasons": codes})
        return Outcome(
            "returned",
            {
                "status": "returned",
                "unicorn_id": unicorn_id,
                "name": CATALOG[unicorn_id],
                "rented_at": active["rented_at"],
                "returned_at": now,
                "caller": self._customer,
            },
        )

    def history(self) -> Outcome:
        """Every rental of the customer, returned or not, newest first. A production service
        would page; the sample reads the whole partition."""
        pages = self._client.get_paginator("query").paginate(
            TableName=self._rentals,
            KeyConditionExpression=Key("customer").eq(self._customer),
            ConsistentRead=True,
        )
        items = sorted(
            (item for page in pages for item in page["Items"]),
            key=lambda item: item["rented_at"],
            reverse=True,
        )
        return Outcome(
            "listed", {"caller": self._customer, "rentals": [rental_entry(i) for i in items]}
        )


def open_rentals(
    customer: str,
    settings: Settings,
    *,
    sts: Any = None,
    clock: Callable[[], str] | None = None,
) -> CustomerRentals:
    """The customer's rentals with credentials of a tenant role session tagged with the
    customer. No fallback to the execution role, which has no DynamoDB permissions anyway."""
    require_subject(customer)
    # A client with a region calls the regional STS endpoint (botocore's default).
    sts = sts or boto3.client("sts", region_name=settings.region)
    credentials = sts.assume_role(
        RoleArn=settings.tenant_role_arn,
        RoleSessionName=SESSION_NAME,
        DurationSeconds=SESSION_SECONDS,
        Tags=[{"Key": TENANT_TAG, "Value": customer}],
    )["Credentials"]
    dynamodb = boto3.resource(
        "dynamodb",
        region_name=settings.region,
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
    )
    return CustomerRentals(customer, dynamodb.meta.client, settings, clock)


def open_from_env(customer: str) -> CustomerRentals:
    return open_rentals(customer, Settings.from_env())


Opener = Callable[[str], CustomerRentals]


def with_store(
    caller: Mapping[str, Any],
    unicorn_id: str | None,
    opener: Opener,
    action: Callable[[CustomerRentals], Outcome],
) -> Outcome:
    """Checks the caller and the unicorn before any AWS call, then runs `action` on the
    caller's rentals. AWS errors reach the agent as one generic message."""
    customer = customer_of(caller)
    if customer is None:
        return Outcome("invalid_caller", {"error": "caller has no usable subject"})
    if unicorn_id is not None and unicorn_id not in CATALOG:
        known = ", ".join(CATALOG)
        return Outcome(
            "unknown_unicorn", {"error": f"unknown unicorn {unicorn_id}; known: {known}"}
        )
    try:
        return action(opener(customer))
    except NotConfigured as error:
        return store_error({"errorCode": "NotConfigured", "missing": str(error)})
    except ClientError as error:
        return store_error({"errorCode": error.response.get("Error", {}).get("Code", "")})
    except BotoCoreError as error:
        return store_error({"errorCode": type(error).__name__})


def rent(caller: Mapping[str, Any], unicorn_id: str, opener: Opener = open_from_env) -> Outcome:
    client_id = caller.get("client_id")
    return with_store(
        caller, unicorn_id, opener, lambda rentals: rentals.rent(unicorn_id, client_id)
    )


def give_back(
    caller: Mapping[str, Any], unicorn_id: str, opener: Opener = open_from_env
) -> Outcome:
    return with_store(caller, unicorn_id, opener, lambda rentals: rentals.give_back(unicorn_id))


def history(caller: Mapping[str, Any], opener: Opener = open_from_env) -> Outcome:
    return with_store(caller, None, opener, lambda rentals: rentals.history())
