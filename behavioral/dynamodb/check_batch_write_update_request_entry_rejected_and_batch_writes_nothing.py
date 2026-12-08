"""batch-write-update-request-entry-rejected-and-batch-writes-nothing."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-update-request-entry-rejected-and-batch-writes-nothing"
GROUP = "batch-write"
SERVICES = ["dynamodb"]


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A BatchWriteItem entry that is an update rather than a put or delete is refused, and the
    put beside it in the same batch is not written; the same batch with only puts succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_WriteRequest.html
    """
    ddb = ctx.client("dynamodb")
    # A client with its own config, so the body rewrite below touches no other client.
    batch = ctx.client("dynamodb", config=Config(parameter_validation=False, retries={"max_attempts": 3}))
    table = ctx.unique_name("sim2real-bwupd-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ddb.put_item(TableName=table, Item={"pk": {"S": "sku-1"}, "stock": {"N": "5"}})

    def make_update(request, **_):
        body = json.loads(request.body)
        body["RequestItems"][table][0] = {"UpdateRequest": {
            "Key": {"pk": {"S": "sku-1"}},
            "UpdateExpression": "SET stock = :s",
            "ExpressionAttributeValues": {":s": {"N": "9"}},
        }}
        request.data = json.dumps(body).encode()

    entries = [
        {"PutRequest": {"Item": {"pk": {"S": "sku-1"}, "stock": {"N": "9"}}}},
        {"PutRequest": {"Item": {"pk": {"S": "sku-2"}, "stock": {"N": "1"}}}},
    ]
    hook_id = ctx.unique_name("bw-update-")
    batch.meta.events.register("before-sign.dynamodb.BatchWriteItem", make_update, unique_id=hook_id)
    try:
        got = _refusal(lambda: batch.batch_write_item(RequestItems={table: entries}))
    finally:
        batch.meta.events.unregister("before-sign.dynamodb.BatchWriteItem", unique_id=hook_id)
    want = ("ValidationException",
            "Supplied AttributeValue has more than one datatypes set, "
            "must contain exactly one of the supported datatypes")
    assert got == want, f"a batch holding an UpdateRequest entry gave {got!r}, expected {want!r}"

    assert _read(ddb, table, "sku-1") == {"pk": {"S": "sku-1"}, "stock": {"N": "5"}}, (
        f"the refused batch changed sku-1 to {_read(ddb, table, 'sku-1')!r}"
    )
    assert _read(ddb, table, "sku-2") is None, (
        f"the refused batch still wrote its put entry: {_read(ddb, table, 'sku-2')!r}"
    )

    out = ddb.batch_write_item(RequestItems={table: entries})
    assert out.get("UnprocessedItems") == {}, f"the put-only batch left {out.get('UnprocessedItems')!r} unprocessed"
    assert _read(ddb, table, "sku-1") == {"pk": {"S": "sku-1"}, "stock": {"N": "9"}}, (
        f"the put-only batch left sku-1 as {_read(ddb, table, 'sku-1')!r}"
    )
    assert _read(ddb, table, "sku-2") == {"pk": {"S": "sku-2"}, "stock": {"N": "1"}}, (
        f"the put-only batch left sku-2 as {_read(ddb, table, 'sku-2')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
