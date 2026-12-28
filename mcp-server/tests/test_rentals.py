import json

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from conftest import ALEX, CLIENT_ID, REGION, SAM, TENANT_ROLE_ARN, caller, table_items

import rentals
from rentals import CustomerRentals, Settings, customer_of, give_back, history, rent

T0 = "2026-12-25T17:00:00.000Z"
T1 = "2026-12-25T17:00:01.000Z"
T2 = "2026-12-25T17:00:02.000Z"
T3 = "2026-12-25T17:00:03.000Z"


def never(customer: str) -> CustomerRentals:
    raise AssertionError("no AWS call expected")


class FailingClient:
    """A DynamoDB client whose named methods raise; everything else goes to moto."""

    def __init__(self, client, **errors) -> None:
        self._client = client
        self._errors = errors

    def __getattr__(self, name):
        if name in self._errors:

            def fail(*_args, **_kwargs):
                raise self._errors[name]

            return fail
        return getattr(self._client, name)


def failing_opener(settings, clock, **errors):
    client = boto3.resource("dynamodb", region_name=REGION).meta.client

    def opener(customer: str) -> CustomerRentals:
        return CustomerRentals(customer, FailingClient(client, **errors), settings, clock)

    return opener


def canceled(*codes: str) -> ClientError:
    client = boto3.client("dynamodb", region_name=REGION)
    return client.exceptions.TransactionCanceledException(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "canceled"},
            "CancellationReasons": [{"Code": code} for code in codes],
        },
        "TransactWriteItems",
    )


# The subject


def test_customer_is_the_sub_when_it_fits_the_pattern():
    assert customer_of({"sub": ALEX}) == ALEX
    assert customer_of({"sub": "a" * 128}) == "a" * 128


@pytest.mark.parametrize("sub", ["", "a#b", "a" * 129, "a b", "a/b", None, 7])
def test_customer_is_none_for_an_unusable_sub(sub):
    assert customer_of({"sub": sub}) is None
    assert customer_of({}) is None


@pytest.mark.parametrize("sub", ["", "a#b", "a" * 129])
def test_an_invalid_sub_stops_every_tool_before_any_aws_call(sub):
    error = {"error": "caller has no usable subject"}
    for outcome in [
        rent({"sub": sub}, "u-1", never),
        give_back({"sub": sub}, "u-1", never),
        history({"sub": sub}, never),
    ]:
        assert (outcome.name, outcome.result) == ("invalid_caller", error)


def test_rentals_refuse_an_unvalidated_customer(settings):
    with pytest.raises(ValueError):
        CustomerRentals("a#b", object(), settings)
    with pytest.raises(ValueError):
        rentals.open_rentals("a#b", settings, sts=object())


# The catalog


def test_an_unknown_unicorn_stops_before_any_aws_call():
    error = {"error": "unknown unicorn u-9; known: u-1, u-2, u-3, u-4, u-5"}
    for outcome in [rent(caller(ALEX), "u-9", never), give_back(caller(ALEX), "u-9", never)]:
        assert (outcome.name, outcome.result) == ("unknown_unicorn", error)


# Renting


def test_alex_rents_a_unicorn(opener):
    outcome = rent(caller(ALEX), "u-1", opener)
    assert outcome.name == "rented"
    assert outcome.result == {
        "status": "rented",
        "unicorn_id": "u-1",
        "name": "Sparkle",
        "rented_at": T0,
        "caller": ALEX,
    }
    assert table_items("Unicorns") == [{"unicorn_id": "u-1", "holder": ALEX, "rented_at": T0}]
    assert table_items("Rentals") == [
        {
            "customer": ALEX,
            "rental": f"u-1#{T0}",
            "unicorn_id": "u-1",
            "rented_at": T0,
            "rented_via": CLIENT_ID,
        }
    ]


def test_a_rental_without_a_client_id_has_no_rented_via(opener):
    assert rent({"sub": ALEX}, "u-1", opener).name == "rented"
    assert "rented_via" not in table_items("Rentals")[0]


def test_alex_cannot_rent_the_same_unicorn_twice(opener):
    rent(caller(ALEX), "u-1", opener)
    before = (table_items("Rentals"), table_items("Unicorns"))
    outcome = rent(caller(ALEX), "u-1", opener)
    assert (outcome.name, outcome.result) == ("already_rented", {"error": "you already rent u-1"})
    assert (table_items("Rentals"), table_items("Unicorns")) == before


def test_sam_gets_no_trace_of_alex(opener):
    rent(caller(ALEX), "u-1", opener)
    before = (table_items("Rentals"), table_items("Unicorns"))

    refused = rent(caller(SAM), "u-1", opener)
    not_his = give_back(caller(SAM), "u-1", opener)
    listed = history(caller(SAM), opener)

    assert (refused.name, refused.result) == ("not_available", {"error": "u-1 is not available"})
    assert (not_his.name, not_his.result) == (
        "no_active_rental",
        {"error": "you have no active rental of u-1"},
    )
    assert (listed.name, listed.result) == ("listed", {"caller": SAM, "rentals": []})
    for outcome in [refused, not_his, listed]:
        assert ALEX not in json.dumps(outcome.result)
        assert ALEX not in json.dumps(outcome.log)
    assert (table_items("Rentals"), table_items("Unicorns")) == before


def test_sam_rents_the_unicorn_after_alex_returns_it(opener):
    rent(caller(ALEX), "u-1", opener)
    returned = give_back(caller(ALEX), "u-1", opener)
    rented = rent(caller(SAM), "u-1", opener)

    assert returned.name == "returned"
    assert returned.result == {
        "status": "returned",
        "unicorn_id": "u-1",
        "name": "Sparkle",
        "rented_at": T0,
        "returned_at": T1,
        "caller": ALEX,
    }
    assert rented.name == "rented"
    assert rented.result["caller"] == SAM
    assert table_items("Unicorns") == [{"unicorn_id": "u-1", "holder": SAM, "rented_at": T2}]
    assert history(caller(ALEX), opener).result == {
        "caller": ALEX,
        "rentals": [
            {
                "unicorn_id": "u-1",
                "name": "Sparkle",
                "rented_at": T0,
                "returned_at": T1,
                "rented_via": CLIENT_ID,
            }
        ],
    }


# Returning


def test_a_second_return_changes_nothing(opener):
    rent(caller(ALEX), "u-1", opener)
    give_back(caller(ALEX), "u-1", opener)
    before = (table_items("Rentals"), table_items("Unicorns"))
    outcome = give_back(caller(ALEX), "u-1", opener)
    assert (outcome.name, outcome.result) == (
        "no_active_rental",
        {"error": "you have no active rental of u-1"},
    )
    assert (table_items("Rentals"), table_items("Unicorns")) == before
    assert table_items("Unicorns") == []


def test_return_of_a_never_rented_unicorn(opener):
    outcome = give_back(caller(ALEX), "u-2", opener)
    assert outcome.result == {"error": "you have no active rental of u-2"}


def test_return_keeps_a_lock_that_another_rental_holds(settings, clock, opener):
    # Alex's rental looks active, but the lock belongs to Sam (an inconsistency the release
    # condition must catch): the transaction cancels and changes nothing.
    rent(caller(SAM), "u-1", opener)
    boto3.resource("dynamodb", region_name=REGION).Table("Rentals").put_item(
        Item={"customer": ALEX, "rental": f"u-1#{T0}", "unicorn_id": "u-1", "rented_at": T0}
    )
    before = (table_items("Rentals"), table_items("Unicorns"))
    outcome = give_back(caller(ALEX), "u-1", opener)
    assert outcome.name == "no_active_rental"
    assert outcome.log == {"cancellationReasons": ["None", "ConditionalCheckFailed"]}
    assert (table_items("Rentals"), table_items("Unicorns")) == before


def test_a_conflicting_return_is_a_store_error(settings, clock, opener):
    rent(caller(ALEX), "u-1", opener)
    conflict = failing_opener(
        settings, clock, transact_write_items=canceled("None", "TransactionConflict")
    )
    outcome = give_back(caller(ALEX), "u-1", conflict)
    assert (outcome.name, outcome.result) == ("store_error", {"error": "rental store unavailable"})
    assert outcome.log == {"cancellationReasons": ["None", "TransactionConflict"]}


# Listing


def test_history_lists_all_rentals_newest_first(opener):
    rent(caller(ALEX), "u-1", opener)  # T0
    rent(caller(ALEX), "u-2", opener)  # T1
    give_back(caller(ALEX), "u-1", opener)  # T2
    rent(caller(ALEX, "client-2"), "u-1", opener)  # T3
    rent(caller(SAM), "u-3", opener)
    assert history(caller(ALEX), opener).result == {
        "caller": ALEX,
        "rentals": [
            {
                "unicorn_id": "u-1",
                "name": "Sparkle",
                "rented_at": T3,
                "returned_at": None,
                "rented_via": "client-2",
            },
            {
                "unicorn_id": "u-2",
                "name": "Nimbus",
                "rented_at": T1,
                "returned_at": None,
                "rented_via": CLIENT_ID,
            },
            {
                "unicorn_id": "u-1",
                "name": "Sparkle",
                "rented_at": T0,
                "returned_at": T2,
                "rented_via": CLIENT_ID,
            },
        ],
    }


# The store


def test_a_rental_in_the_same_millisecond_is_a_store_error(settings):
    def frozen(customer: str) -> CustomerRentals:
        return rentals.open_rentals(customer, settings, clock=lambda: T0)

    rent(caller(ALEX), "u-1", frozen)
    give_back(caller(ALEX), "u-1", frozen)
    before = (table_items("Rentals"), table_items("Unicorns"))
    outcome = rent(caller(ALEX), "u-1", frozen)
    assert (outcome.name, outcome.result) == ("store_error", {"error": "rental store unavailable"})
    assert outcome.log == {"cancellationReasons": ["None", "ConditionalCheckFailed"]}
    assert (table_items("Rentals"), table_items("Unicorns")) == before


def test_a_dynamodb_error_reaches_the_agent_as_a_generic_message(settings, clock):
    denied = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": f"not allowed for {ALEX}"}},
        "Query",
    )
    opener = failing_opener(settings, clock, query=denied, get_paginator=denied)
    for outcome in [
        give_back(caller(ALEX), "u-1", opener),
        history(caller(ALEX), opener),
    ]:
        assert (outcome.name, outcome.result) == (
            "store_error",
            {"error": "rental store unavailable"},
        )
        assert outcome.log == {"errorCode": "AccessDeniedException"}


def test_a_connection_error_is_a_store_error(settings, clock):
    unreachable = EndpointConnectionError(endpoint_url="https://dynamodb.example.com")
    outcome = rent(
        caller(ALEX), "u-1", failing_opener(settings, clock, transact_write_items=unreachable)
    )
    assert (outcome.name, outcome.log) == ("store_error", {"errorCode": "EndpointConnectionError"})


def test_settings_come_from_the_environment_or_the_store_stays_closed(monkeypatch):
    env = {
        "RENTALS_TABLE": "Rentals",
        "UNICORNS_TABLE": "Unicorns",
        "RENTALS_REGION": REGION,
        "RENTALS_TENANT_ROLE_ARN": TENANT_ROLE_ARN,
    }
    assert Settings.from_env(env) == Settings("Rentals", "Unicorns", REGION, TENANT_ROLE_ARN)
    with pytest.raises(rentals.NotConfigured, match="RENTALS_TENANT_ROLE_ARN"):
        Settings.from_env({**env, "RENTALS_TENANT_ROLE_ARN": ""})

    for name in env:
        monkeypatch.delenv(name, raising=False)
    outcome = rent(caller(ALEX), "u-1", rentals.open_from_env)
    assert (outcome.name, outcome.result) == ("store_error", {"error": "rental store unavailable"})
    assert outcome.log["errorCode"] == "NotConfigured"


# The tenant session


def test_each_call_assumes_the_tenant_role_tagged_with_the_customer(settings, monkeypatch):
    class Sts:
        def __init__(self) -> None:
            self.calls: list[dict] = []

        def assume_role(self, **kwargs):
            self.calls.append(kwargs)
            return {
                "Credentials": {
                    "AccessKeyId": "fake-access-key-id",
                    "SecretAccessKey": "fake-secret",
                    "SessionToken": "fake-token",
                }
            }

    resources = []
    real_resource = boto3.resource

    def resource(*args, **kwargs):
        resources.append(kwargs)
        return real_resource(*args, **kwargs)

    monkeypatch.setattr(rentals.boto3, "resource", resource)
    sts = Sts()
    rentals.open_rentals(ALEX, settings, sts=sts)

    assert sts.calls == [
        {
            "RoleArn": TENANT_ROLE_ARN,
            "RoleSessionName": "unicorn-rentals",
            "DurationSeconds": 900,
            "Tags": [{"Key": "customer", "Value": ALEX}],
        }
    ]
    assert resources == [
        {
            "region_name": REGION,
            "aws_access_key_id": "fake-access-key-id",
            "aws_secret_access_key": "fake-secret",
            "aws_session_token": "fake-token",
        }
    ]


def test_an_outcome_is_one_of_the_fixed_words():
    with pytest.raises(ValueError):
        rentals.Outcome("rented_to_sam", {})
