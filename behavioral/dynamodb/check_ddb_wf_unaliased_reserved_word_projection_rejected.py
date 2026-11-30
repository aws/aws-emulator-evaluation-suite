"""ddb-wf-unaliased-reserved-word-projection-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-unaliased-reserved-word-projection-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A bare reserved word (`status`) in BatchGetItem's per-table ProjectionExpression is
    rejected with the exact message; aliased, every requested key projects it.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)
    keys = [{"id": {"S": item_id}, "timestamp": {"S": stamp}} for item_id, stamp, _wf, _status in _ITEMS]

    code, message = _error(lambda: ddb.batch_get_item(RequestItems={
        name: {"Keys": keys, "ProjectionExpression": "id,status", "ConsistentRead": True},
    }))
    assert code == "ValidationException", (
        f"an unaliased reserved word in BatchGetItem's ProjectionExpression raised {code!r}, "
        f"expected 'ValidationException'"
    )
    expected = "Invalid ProjectionExpression: Attribute name is a reserved keyword; reserved keyword: status"
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # The aliased form resolves `#s` for every requested key, not just one.
    ok = ddb.batch_get_item(RequestItems={
        name: {"Keys": keys, "ProjectionExpression": "id,#s",
               "ExpressionAttributeNames": {"#s": "status"}, "ConsistentRead": True},
    })
    assert ok["UnprocessedKeys"] == {}, (
        f"the aliased BatchGetItem left {ok['UnprocessedKeys']!r} unprocessed, expected none"
    )
    items = ok["Responses"][name]
    assert len(items) == len(_ITEMS), (
        f"the aliased BatchGetItem returned {len(items)!r} items, expected {len(_ITEMS)}"
    )
    shapes = [sorted(i) for i in items]
    assert shapes == [["id", "status"]] * len(_ITEMS), (
        f"the aliased BatchGetItem items carry attributes {shapes!r}, expected id+status on every item"
    )
    got = {i["id"]["S"]: i["status"]["S"] for i in items}
    want = {item_id: status for item_id, _stamp, _wf, status in _ITEMS}
    assert got == want, (
        f"the aliased BatchGetItem returned statuses {got!r}, expected {want!r} -- `#s` must "
        f"resolve to the reserved attribute `status` for every requested key"
    )


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises. RAISES when fn() unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call SUCCEEDED and returned {result!r}; real AWS rejects it")


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-resv-")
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
