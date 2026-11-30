"""vvd-put-attribute-not-exists-rejects-existing-composite-key."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "vvd-put-attribute-not-exists-rejects-existing-composite-key"
GROUP = "table-substrate"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """attribute_not_exists(PK) is evaluated against the item at the full (PK, SK) key: a repeat
    put fails with ConditionalCheckFailedException and keeps the value; a new SK succeeds."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-vvd-cond-")
    _pk_sk_table(ctx, ddb, name)

    def put(sk: str, v: str):
        return ddb.put_item(TableName=name, ConditionExpression="attribute_not_exists(PK)",
                            Item={"PK": {"S": "APP#1"}, "SK": {"S": sk}, "v": {"S": v}})

    put("META", "original")
    code, msg = _error(lambda: put("META", "overwrite"))
    assert code == "ConditionalCheckFailedException", f"a guarded put on an existing key raised {code!r}"
    expected = "The conditional request failed"
    assert msg == expected, f"expected message {expected!r}, got {msg!r}"
    kept = ddb.get_item(TableName=name, Key={"PK": {"S": "APP#1"}, "SK": {"S": "META"}},
                        ConsistentRead=True)["Item"]["v"]["S"]
    assert kept == "original", f"the refused put changed the stored value to {kept!r}"

    # Positive control: same partition, new sort key — no item exists there, so it is accepted.
    put("CONFIG", "second")
    n = ddb.query(TableName=name, ConsistentRead=True, KeyConditionExpression="PK = :p",
                  ExpressionAttributeValues={":p": {"S": "APP#1"}})["Count"]
    assert n == 2, f"partition APP#1 holds {n} items after the control put, expected 2"


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; a call that succeeds raises."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _drop(ddb, name: str) -> None:
    """Delete a table, waiting out CREATING; a failure raises."""
    last = None
    for _ in range(40):
        try:
            ddb.delete_table(TableName=name)
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            if "ResourceNotFoundException" in str(exc):
                return
            if "ResourceInUseException" not in str(exc):
                break
            time.sleep(3)
    raise RuntimeError(f"could not delete table {name}: {last}")


def _pk_sk_table(ctx, ddb, name: str) -> dict:
    """Create an on-demand table with string PK hash and SK range keys and wait for ACTIVE."""
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
