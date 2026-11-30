"""ddb-wf-scan-projection-aliases-reserved-word-status."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-scan-projection-aliases-reserved-word-status"
GROUP = "data-plane"
SERVICES = ["dynamodb"]

#: (id, timestamp, workflowId, status).
_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ProjectionExpression aliasing reserved word `status` returns exactly the named attributes.

    The unnamed sort key `timestamp` is withheld and `#s` resolves via ExpressionAttributeNames.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)

    resp = ddb.scan(
        TableName=name,
        ProjectionExpression="id,workflowId,#s",
        ExpressionAttributeNames={"#s": "status"},
    ConsistentRead=True)
    assert resp["Count"] == len(_ITEMS), (
        f"the projected scan returned Count {resp['Count']!r}, expected {len(_ITEMS)} -- a "
        f"ProjectionExpression narrows ATTRIBUTES, never the item set"
    )
    assert resp["ScannedCount"] == len(_ITEMS), (
        f"ScannedCount is {resp['ScannedCount']!r}, expected {len(_ITEMS)}"
    )
    shapes = [sorted(item) for item in resp["Items"]]
    assert shapes == [["id", "status", "workflowId"]] * len(_ITEMS), (
        f"the projected items carry attributes {shapes!r}; every item must carry exactly "
        f"id+workflowId+status, and the sort key `timestamp` must be WITHHELD because the "
        f"expression does not name it"
    )
    got = {i["id"]["S"]: (i["workflowId"]["S"], i["status"]["S"]) for i in resp["Items"]}
    want = {i: (w, s) for i, _t, w, s in _ITEMS}
    assert got == want, (
        f"the projected values are {got!r}, expected {want!r} -- `#s` must resolve to the reserved "
        f"attribute `status` and carry its stored value"
    )


def _seed(ctx) -> str:
    """Create the table, write the three seeded items, and return the table name."""
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-proj-")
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
    for item_id, stamp, workflow, status in _ITEMS:
        ddb.put_item(TableName=name, Item={
            "id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status},
        })
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
