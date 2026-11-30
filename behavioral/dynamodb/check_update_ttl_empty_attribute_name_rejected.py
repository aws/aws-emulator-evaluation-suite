"""update-ttl-empty-attribute-name-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ttl-empty-attribute-name-rejected"
GROUP = "ttl"
SERVICES = ["dynamodb"]

_ENABLE_BUDGET_S = 300.0


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; an accepted call raises instead."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {result!r}")


def _drop_table(ddb, table):
    """Delete ``table``; a table already gone counts as deleted, anything else raises."""

    def undo() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTimeToLive refuses an empty TTL AttributeName by the model's minimum length and leaves
    TTL DISABLED, while a one-character name is accepted and reported back once TTL is ENABLED.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-behav-ttlmin-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    got = _refusal(lambda: unchecked.update_time_to_live(
        TableName=table, TimeToLiveSpecification={"Enabled": True, "AttributeName": ""},
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value '' at 'timeToLiveSpecification.attributeName' "
        "failed to satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty TTL AttributeName: expected {want!r}, got {got!r}"

    untouched = ddb.describe_time_to_live(TableName=table)["TimeToLiveDescription"]
    assert untouched == {"TimeToLiveStatus": "DISABLED"}, (
        f"the refused UpdateTimeToLive changed the TTL description: {untouched!r}"
    )

    answer = ddb.update_time_to_live(
        TableName=table, TimeToLiveSpecification={"Enabled": True, "AttributeName": "e"},
    )["TimeToLiveSpecification"]
    assert answer == {"Enabled": True, "AttributeName": "e"}, (
        f"UpdateTimeToLive with a one-character name answered {answer!r}"
    )

    deadline = time.monotonic() + _ENABLE_BUDGET_S
    while True:
        described = ddb.describe_time_to_live(TableName=table)["TimeToLiveDescription"]
        if described.get("TimeToLiveStatus") == "ENABLED":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"TTL on 'e' did not reach ENABLED in {_ENABLE_BUDGET_S}s: {described!r}")
        time.sleep(3.0)
    assert described == {"TimeToLiveStatus": "ENABLED", "AttributeName": "e"}, (
        f"DescribeTimeToLive reported {described!r}, expected ENABLED on the one-character name 'e'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
