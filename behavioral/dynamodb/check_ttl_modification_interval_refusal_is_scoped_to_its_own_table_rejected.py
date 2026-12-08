"""ttl-modification-interval-refusal-is-scoped-to-its-own-table-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ttl-modification-interval-refusal-is-scoped-to-its-own-table-rejected"
GROUP = "ttl"
SERVICES = ["dynamodb"]

TTL_ATTR = "purge_after"
INTERVAL_MESSAGE = "Time to live has been modified multiple times within a fixed interval"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    answer = {k: v for k, v in answer.items() if k != "ResponseMetadata"}
    raise AssertionError(f"the TTL change was expected to be refused but was accepted: {answer!r}")


def _new_table(ctx, ddb, label: str) -> str:
    name = ctx.unique_name(f"sim2real-ttlscope-{label}-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: ddb.delete_table(TableName=n),
                             "ResourceNotFoundException"))
    return name


def _ttl_state(ddb, table: str) -> tuple:
    desc = ddb.describe_time_to_live(TableName=table)["TimeToLiveDescription"]
    return desc.get("TimeToLiveStatus"), desc.get("AttributeName")


def _await_enabled(ddb, table: str, budget_s: float = 150.0) -> tuple:
    """Poll DescribeTimeToLive until TTL is ENABLED; raise with the last state otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        state = _ttl_state(ddb, table)
        if state[0] == "ENABLED":
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"TTL on a table never reached ENABLED; last state {state!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The one-change-per-interval TTL refusal binds only the table that was just changed: a second
    change on it is refused and leaves TTL ENABLED, while another table still accepts its first.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateTimeToLive.html
    """
    ddb = ctx.client("dynamodb")
    first = _new_table(ctx, ddb, "a")
    second = _new_table(ctx, ddb, "b")
    waiter = ddb.get_waiter("table_exists")
    for name in (first, second):
        waiter.wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    spec_on = {"Enabled": True, "AttributeName": TTL_ATTR}
    spec_off = {"Enabled": False, "AttributeName": TTL_ATTR}

    echoed = ddb.update_time_to_live(TableName=first, TimeToLiveSpecification=spec_on)
    assert echoed["TimeToLiveSpecification"] == spec_on, (
        f"enabling TTL on the first table must echo {spec_on!r}; got "
        f"{echoed['TimeToLiveSpecification']!r}"
    )
    live = _await_enabled(ddb, first)
    assert live == ("ENABLED", TTL_ATTR), (
        f"the first table's TTL must be ENABLED on {TTL_ATTR!r}; got {live!r}"
    )

    refused = _refusal(
        lambda: ddb.update_time_to_live(TableName=first, TimeToLiveSpecification=spec_off)
    )
    assert refused == ("ValidationException", INTERVAL_MESSAGE), (
        f"a second TTL change on the same table inside the interval must be refused with "
        f"('ValidationException', {INTERVAL_MESSAGE!r}); got {refused!r}"
    )
    assert _ttl_state(ddb, first) == ("ENABLED", TTL_ATTR), (
        f"the refused disable must leave the first table's TTL ENABLED on {TTL_ATTR!r}; got "
        f"{_ttl_state(ddb, first)!r}"
    )

    assert _ttl_state(ddb, second) == ("DISABLED", None), (
        f"the untouched second table must still report TTL DISABLED with no attribute; got "
        f"{_ttl_state(ddb, second)!r}"
    )
    accepted = ddb.update_time_to_live(TableName=second, TimeToLiveSpecification=spec_on)
    assert accepted["TimeToLiveSpecification"] == spec_on, (
        f"the second table's first TTL change must be accepted although the first table is inside "
        f"its interval; got {accepted['TimeToLiveSpecification']!r}"
    )
    assert _await_enabled(ddb, second) == ("ENABLED", TTL_ATTR), (
        f"the second table's TTL must reach ENABLED on {TTL_ATTR!r}; got {_ttl_state(ddb, second)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
