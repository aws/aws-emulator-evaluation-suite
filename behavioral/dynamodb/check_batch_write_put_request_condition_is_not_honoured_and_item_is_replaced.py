"""batch-write-put-request-condition-is-not-honoured-and-item-is-replaced."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-put-request-condition-is-not-honoured-and-item-is-replaced"
GROUP = "batch-write"
SERVICES = ["dynamodb"]

_GUARD = "attribute_not_exists(pk)"


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone; only not-found means already deleted."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _refusal(fn) -> tuple:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _read(ddb, table: str, key: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """BatchWriteItem takes no condition: a PutRequest carrying one replaces the existing item whole,
    while PutItem with the same condition on the same item is refused and leaves it untouched.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    # A client with its own config, so the body rewrite below touches no other client.
    batch = ctx.client("dynamodb", config=Config(parameter_validation=False, retries={"max_attempts": 3}))
    table = ctx.unique_name("sim2real-bwcond-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    seeded = {"pk": {"S": "order-7"}, "state": {"S": "placed"}, "note": {"S": "keep me"}}
    ddb.put_item(TableName=table, Item=seeded)

    code, message = _refusal(lambda: ddb.put_item(
        TableName=table, Item={"pk": {"S": "order-7"}, "state": {"S": "shipped"}}, ConditionExpression=_GUARD))
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"PutItem guarded by {_GUARD} on an existing item gave {(code, message)!r}"
    )
    assert _read(ddb, table, "order-7") == seeded, (
        f"the refused PutItem changed the item to {_read(ddb, table, 'order-7')!r}"
    )

    def add_condition(request, **_):
        body = json.loads(request.body)
        for entry in body["RequestItems"][table]:
            entry["PutRequest"]["ConditionExpression"] = _GUARD
        request.data = json.dumps(body).encode()

    hook_id = ctx.unique_name("bw-condition-")
    batch.meta.events.register("before-sign.dynamodb.BatchWriteItem", add_condition, unique_id=hook_id)
    try:
        out = batch.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": {"pk": {"S": "order-7"}, "state": {"S": "shipped"}}}},
            {"PutRequest": {"Item": {"pk": {"S": "order-8"}, "state": {"S": "placed"}}}},
        ]})
    finally:
        batch.meta.events.unregister("before-sign.dynamodb.BatchWriteItem", unique_id=hook_id)
    assert out.get("UnprocessedItems") == {}, f"the batch left items unprocessed: {out.get('UnprocessedItems')!r}"

    replaced = _read(ddb, table, "order-7")
    assert replaced == {"pk": {"S": "order-7"}, "state": {"S": "shipped"}}, (
        f"the batch put over an existing item should replace it whole, ignoring the condition; read {replaced!r}"
    )
    fresh = _read(ddb, table, "order-8")
    assert fresh == {"pk": {"S": "order-8"}, "state": {"S": "placed"}}, f"the new batch item reads {fresh!r}"

    scanned = ddb.scan(TableName=table, ConsistentRead=True, Select="COUNT")
    assert scanned["Count"] == 2, f"the table should hold exactly the two keys written, counted {scanned['Count']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
