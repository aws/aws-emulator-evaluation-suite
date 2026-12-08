"""batch-write-item-update-request-entry-rejected."""
from __future__ import annotations

import contextlib
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-update-request-entry-rejected"
GROUP = "batch-write"
SERVICES = ["dynamodb"]

_EVENT = "before-sign.dynamodb.BatchWriteItem"
_UPDATE = {
    "UpdateExpression": "SET v = :n, w = :w",
    "ExpressionAttributeValues": {":n": {"N": "2"}, ":w": {"S": "from-update"}},
}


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


def _delete_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the batch to be refused, but it succeeded: {result!r}")


@contextlib.contextmanager
def _body_rewrite(ddb, mutate):
    """Rewrite the serialized BatchWriteItem body before signing, for members the SDK omits."""

    def handler(request, **_):
        body = json.loads(request.data)
        mutate(body)
        request.data = json.dumps(body).encode("utf-8")

    ddb.meta.events.register(_EVENT, handler)
    try:
        yield
    finally:
        ddb.meta.events.unregister(_EVENT, handler)


def _item(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchWriteItem has no update entry: an entry holding only an UpdateRequest is refused and the
    item is unchanged, and an UpdateRequest beside a PutRequest is ignored while the put applies.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwi-upd-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    seed = {"pk": {"S": "row"}, "v": {"N": "1"}}
    ddb.put_item(TableName=table, Item=seed)

    def update_only(body):
        entry = body["RequestItems"][table][0]
        del entry["PutRequest"]
        entry["UpdateRequest"] = {"Key": {"pk": {"S": "row"}}, **_UPDATE}

    placeholder = [{"PutRequest": {"Item": {"pk": {"S": "row"}, "v": {"N": "7"}}}}]
    with _body_rewrite(ddb, update_only):
        got = _refusal(lambda: ddb.batch_write_item(RequestItems={table: placeholder}))
    want = (
        "ValidationException",
        "Supplied AttributeValue has more than one datatypes set, "
        "must contain exactly one of the supported datatypes",
    )
    assert got == want, f"a batch entry holding only an UpdateRequest gave {got!r}, expected {want!r}"
    after_refusal = _item(ddb, table, "row")
    assert after_refusal == seed, (
        f"the refused UpdateRequest entry changed the item to {after_refusal!r}, expected {seed!r}"
    )

    def update_beside_put(body):
        body["RequestItems"][table][0]["UpdateRequest"] = {"Key": {"pk": {"S": "row"}}, **_UPDATE}

    put = {"pk": {"S": "row"}, "v": {"N": "3"}}
    with _body_rewrite(ddb, update_beside_put):
        resp = ddb.batch_write_item(RequestItems={table: [{"PutRequest": {"Item": put}}]})
    assert resp["UnprocessedItems"] == {}, (
        f"the put beside an UpdateRequest came back unprocessed: {resp['UnprocessedItems']!r}"
    )
    after_put = _item(ddb, table, "row")
    assert after_put == put, (
        f"after a PutRequest carrying an UpdateRequest beside it the item reads {after_put!r}; "
        f"expected exactly the put item {put!r}, with no attribute the update expression sets"
    )

    # The same update expression is valid where updates are supported.
    ddb.update_item(TableName=table, Key={"pk": {"S": "row"}}, **_UPDATE)
    updated = _item(ddb, table, "row")
    want_updated = {"pk": {"S": "row"}, "v": {"N": "2"}, "w": {"S": "from-update"}}
    assert updated == want_updated, (
        f"UpdateItem with the same expression left {updated!r}, expected {want_updated!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
