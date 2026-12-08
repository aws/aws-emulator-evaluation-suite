"""batch-write-item-put-request-condition-expression-not-evaluated."""
from __future__ import annotations

import contextlib
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-put-request-condition-expression-not-evaluated"
GROUP = "batch-write"
SERVICES = ["dynamodb"]

_GUARD = "attribute_not_exists(pk)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; raises if the call succeeds instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the guarded put to be refused, but it returned {result!r}")


@contextlib.contextmanager
def _with_put_condition(ddb, table: str):
    """Add a ConditionExpression to the first PutRequest of the signed BatchWriteItem body."""

    def handler(request, **_):
        body = json.loads(request.data)
        body["RequestItems"][table][0]["PutRequest"]["ConditionExpression"] = _GUARD
        request.data = json.dumps(body).encode("utf-8")

    ddb.meta.events.register("before-sign.dynamodb.BatchWriteItem", handler)
    try:
        yield
    finally:
        ddb.meta.events.unregister("before-sign.dynamodb.BatchWriteItem", handler)


def _read(ddb, table: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": "guarded"}}, ConsistentRead=True).get("Item")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchWriteItem puts take no condition: a ConditionExpression inside a PutRequest is not
    evaluated, so the put overwrites an item that the same guard on PutItem protects.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwi-cond-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    original = {"pk": {"S": "guarded"}, "owner": {"S": "first"}}
    ddb.put_item(TableName=table, Item=original)

    # PutItem honours the guard: the item exists, so the put is refused and nothing changes.
    challenger = {"pk": {"S": "guarded"}, "owner": {"S": "second"}}
    got = _refused(lambda: ddb.put_item(TableName=table, Item=challenger, ConditionExpression=_GUARD))
    want = ("ConditionalCheckFailedException", "The conditional request failed")
    assert got == want, f"PutItem with {_GUARD} on an existing item gave {got!r}, expected {want!r}"
    kept = _read(ddb, table)
    assert kept == original, f"the refused PutItem changed the item to {kept!r}, expected {original!r}"

    with _with_put_condition(ddb, table):
        resp = ddb.batch_write_item(RequestItems={table: [{"PutRequest": {"Item": challenger}}]})
    assert resp["UnprocessedItems"] == {}, (
        f"the batch put carrying a condition came back unprocessed: {resp['UnprocessedItems']!r}"
    )
    overwritten = _read(ddb, table)
    assert overwritten == challenger, (
        f"after a batch put carrying {_GUARD} the item reads {overwritten!r}; the condition is not "
        f"evaluated in a batch, so the item must be the put item {challenger!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
