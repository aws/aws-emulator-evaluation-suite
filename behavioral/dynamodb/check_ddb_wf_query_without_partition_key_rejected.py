"""ddb-wf-query-without-partition-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-wf-query-without-partition-key-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A base-table Query keyed on a non-key, unindexed attribute is rejected by exact message;
    the identical predicate is legal as a Scan filter and Query still works on the real key."""
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)

    code, message = _error(lambda: ddb.query(
        TableName=name, KeyConditionExpression="workflowId = :w",
        ExpressionAttributeValues={":w": {"S": "wf-alpha"}},
    ))
    assert code == "ValidationException", (
        f"a Query keyed on the non-key attribute `workflowId` raised {code!r}, expected "
        f"'ValidationException'"
    )
    expected = "Query condition missed key schema element: id"
    assert message == expected, f"expected the exact message {expected!r}, got {message!r}"

    # The effect is absent: no read happened, so nothing about the estate changed.
    assert ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True)["Count"] == len(_ITEMS), (
        f"the table no longer holds {len(_ITEMS)} items after the rejected query"
    )

    # Two positive controls: the same predicate as a Scan FILTER, and a Query on the real key.
    filtered = ddb.scan(
        TableName=name, FilterExpression="workflowId = :w",
        ExpressionAttributeValues={":w": {"S": "wf-alpha"}},
    ConsistentRead=True)
    alpha = sum(1 for _i, _t, w, _s in _ITEMS if w == "wf-alpha")
    assert filtered["Count"] == alpha, (
        f"the Scan control with the identical predicate returned {filtered['Count']!r} items, "
        f"expected {alpha} -- the predicate is legal, only Query's use of it is not"
    )
    keyed = ddb.query(TableName=name, KeyConditionExpression="id = :i",
                      ExpressionAttributeValues={":i": {"S": "web-001"}})
    assert keyed["Count"] == 1, (
        f"the Query control on the real partition key returned {keyed['Count']!r} items, expected 1"
    )


def _error(fn):
    """The (Error.Code, Error.Message) fn() raises. RAISES when the call unexpectedly succeeds."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-qkey-")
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
