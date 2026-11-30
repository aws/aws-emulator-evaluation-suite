"""update-condition-in-list-matches-binary-attribute-by-exact-bytes."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-in-list-matches-binary-attribute-by-exact-bytes"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]
STORED = bytes([0x00, 0x7F, 0x80, 0xFF, 0x41])


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_active(ddb, ctx, table: str) -> None:
    """Poll DescribeTable until the table is ACTIVE, within the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 45.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table!r} still {status!r} when the wait ran out")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was applied: {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A condition `blob IN (...)` on a Binary attribute holds when one listed B value has the same bytes;
    a one-byte-off B value or an S of the same base64 text does not match and the update is not applied.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-binin-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _await_active(ddb, ctx, table)

    key = {"id": {"S": "digest"}}
    ddb.put_item(TableName=table, Item={**key, "blob": {"B": STORED}, "hits": {"N": "0"}})

    near_miss = STORED[:-1] + bytes([STORED[-1] ^ 0x01])
    as_text = base64.b64encode(STORED).decode("ascii")

    # No listed value matches: a near-miss byte string and a String carrying the base64 text.
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD hits :one",
        ConditionExpression="#blob IN (:near, :text)",
        ExpressionAttributeNames={"#blob": "blob"},
        ExpressionAttributeValues={
            ":one": {"N": "1"},
            ":near": {"B": near_miss},
            ":text": {"S": as_text},
        },
    ))
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"an IN list with no byte-equal Binary value answered {(code, message)!r}"
    )
    held = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert held["hits"] == {"N": "0"}, f"the failed condition still applied the update: {held['hits']!r}"

    # The same list with the exact bytes added as a third operand holds.
    out = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD hits :one",
        ConditionExpression="#blob IN (:near, :text, :exact)",
        ExpressionAttributeNames={"#blob": "blob"},
        ExpressionAttributeValues={
            ":one": {"N": "1"},
            ":near": {"B": near_miss},
            ":text": {"S": as_text},
            ":exact": {"B": STORED},
        },
        ReturnValues="UPDATED_NEW",
    )
    assert out["Attributes"] == {"hits": {"N": "1"}}, f"UPDATED_NEW was {out['Attributes']!r}"
    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["hits"] == {"N": "1"}, f"the matching IN condition left hits at {stored['hits']!r}"
    assert stored["blob"] == {"B": STORED}, f"the Binary attribute changed to {stored['blob']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
