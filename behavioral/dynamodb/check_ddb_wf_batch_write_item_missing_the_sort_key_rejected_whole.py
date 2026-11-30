"""ddb-wf-batch-write-item-missing-the-sort-key-rejected-whole."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-wf-batch-write-item-missing-the-sort-key-rejected-whole"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchWriteItem whose one put lacks the timestamp sort key is rejected whole: none of its valid puts land.

    With the sort key restored the identical batch succeeds and every item is readable by its composite key.
    """
    ddb = ctx.client("dynamodb")
    name = _make_table(ctx)

    # Positive control: a well-formed one-item batch on the same table is accepted.
    control = {"id": {"S": "ctl-000"}, "timestamp": {"S": "2024-01-15T09:00:00Z"},
               "workflowId": {"S": "wf-control"}, "status": {"S": "completed"}}
    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": control}}]})
    assert resp["UnprocessedItems"] == {}, f"the control batch left {resp['UnprocessedItems']!r}"

    items = [_item(*row) for row in _ITEMS]
    broken = [dict(i) for i in items]
    del broken[1]["timestamp"]
    got = _error(lambda: ddb.batch_write_item(
        RequestItems={name: [{"PutRequest": {"Item": i}} for i in broken]}))
    assert got == ("ValidationException", "The provided key element does not match the schema"), (
        f"a batch whose second put lacks the sort key raised {got!r}, expected "
        f"('ValidationException', 'The provided key element does not match the schema')"
    )
    assert _stored_ids(ddb, name) == ["ctl-000"], (
        f"after the rejected batch the table holds {_stored_ids(ddb, name)!r}, expected only the "
        f"control item -- the two valid puts in the rejected batch must not land"
    )

    resp = ddb.batch_write_item(RequestItems={name: [{"PutRequest": {"Item": i}} for i in items]})
    assert resp["UnprocessedItems"] == {}, (
        f"the restored batch left {resp['UnprocessedItems']!r} unprocessed"
    )
    for item in items:
        stored = ddb.get_item(TableName=name, ConsistentRead=True,
                              Key={"id": item["id"], "timestamp": item["timestamp"]}).get("Item")
        assert stored == item, (
            f"the restored batch's item {item['id']['S']!r} reads back as {stored!r}, expected {item!r}"
        )


def _item(item_id: str, stamp: str, workflow: str, status: str) -> dict:
    """One typed workflow item."""
    return {"id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status}}


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises. RAISES when the call unexpectedly succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call SUCCEEDED; a put without the sort key must be rejected")


def _stored_ids(ddb, table: str) -> list:
    """Every id in the table, from a paginated strongly consistent scan."""
    ids, kwargs = [], {"TableName": table, "ConsistentRead": True}
    while True:
        resp = ddb.scan(**kwargs)
        ids.extend(i["id"]["S"] for i in resp["Items"])
        if "LastEvaluatedKey" not in resp:
            return sorted(ids)
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _make_table(ctx) -> str:
    """A fresh (id, timestamp) on-demand table."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-bwk-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
