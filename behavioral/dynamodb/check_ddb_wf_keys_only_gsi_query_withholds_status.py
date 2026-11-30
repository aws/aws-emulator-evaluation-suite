"""ddb-wf-keys-only-gsi-query-withholds-status."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-wf-keys-only-gsi-query-withholds-status"
GROUP = "data-plane"
SERVICES = ["dynamodb"]
ERR_VALIDATION = "ValidationException"

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A KEYS_ONLY index returns only the key attributes and withholds `status`, while an ALL
    index on the same items returns it; a ProjectionExpression that names `status` explicitly is
    refused against the KEYS_ONLY index and accepted against the ALL one.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)

    keys_only = ddb.query(
        TableName=name, IndexName="WorkflowKeysOnly",
        KeyConditionExpression="workflowId = :w",
        ExpressionAttributeValues={":w": {"S": "wf-alpha"}},
    )
    alpha = sum(1 for _i, _t, w, _s in _ITEMS if w == "wf-alpha")
    assert keys_only["Count"] == alpha, (
        f"the KEYS_ONLY index query returned Count {keys_only['Count']!r}, expected {alpha}"
    )
    assert keys_only["ScannedCount"] == alpha, (
        f"ScannedCount is {keys_only['ScannedCount']!r}; a key-condition query examines only the "
        f"matching partition, so it must equal {alpha}"
    )
    shapes = [sorted(i) for i in keys_only["Items"]]
    assert shapes == [["id", "timestamp", "workflowId"]] * alpha, (
        f"KEYS_ONLY items carry {shapes!r}; the projection must yield exactly the index key plus "
        f"the table's own two key attributes, and must WITHHOLD `status`"
    )

    # The differential control: the ALL index over the same items DOES carry `status`.
    projected_all = ddb.query(
        TableName=name, IndexName="WorkflowIndex",
        KeyConditionExpression="workflowId = :w",
        ExpressionAttributeValues={":w": {"S": "wf-alpha"}},
    )
    all_shapes = [sorted(i) for i in projected_all["Items"]]
    assert all_shapes == [["id", "status", "timestamp", "workflowId"]] * alpha, (
        f"the ProjectionType=ALL index returned {all_shapes!r}; it must carry every attribute "
        f"including `status`, which is what makes the KEYS_ONLY absence above a real projection"
    )

    # Naming `status` by ProjectionExpression against the KEYS_ONLY index is refused outright,
    # not silently served; the identical expression against the ALL index on the same table and
    # the same partition is the positive control, so the refusal is tied to this one index.
    try:
        ddb.query(
            TableName=name, IndexName="WorkflowKeysOnly",
            KeyConditionExpression="workflowId = :w",
            ExpressionAttributeValues={":w": {"S": "wf-alpha"}},
            ProjectionExpression="#s", ExpressionAttributeNames={"#s": "status"},
        )
        code, message = None, None
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"]["Message"]
    assert code == ERR_VALIDATION, (
        f"a ProjectionExpression naming `status` against the KEYS_ONLY index WorkflowKeysOnly "
        f"must be refused with {ERR_VALIDATION}, got {code}: {message!r}"
    )
    assert message == (
        "One or more parameter values were invalid: Global secondary index WorkflowKeysOnly "
        "does not project [status]"
    ), f"expected AWS's exact ValidationException message, got {message!r}"

    control = ddb.query(
        TableName=name, IndexName="WorkflowIndex",
        KeyConditionExpression="workflowId = :w",
        ExpressionAttributeValues={":w": {"S": "wf-alpha"}},
        ProjectionExpression="#s", ExpressionAttributeNames={"#s": "status"},
    )
    statuses = sorted(i["status"]["S"] for i in control["Items"])
    assert statuses == ["completed"] * alpha, (
        f"the identical ProjectionExpression against the ALL index WorkflowIndex must be accepted "
        f"and return `status`, got {control['Items']!r}"
    )


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-ko-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"},
                              {"AttributeName": "workflowId", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        GlobalSecondaryIndexes=[
            {"IndexName": "WorkflowIndex",
             "KeySchema": [{"AttributeName": "workflowId", "KeyType": "HASH"}],
             "Projection": {"ProjectionType": "ALL"}},
            {"IndexName": "WorkflowKeysOnly",
             "KeySchema": [{"AttributeName": "workflowId", "KeyType": "HASH"}],
             "Projection": {"ProjectionType": "KEYS_ONLY"}},
        ],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    for item_id, stamp, workflow, status in _ITEMS:
        ddb.put_item(TableName=name, Item={
            "id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status},
        })
    _poll_index(ctx, name, "WorkflowKeysOnly", len(_ITEMS))
    _poll_index(ctx, name, "WorkflowIndex", len(_ITEMS))
    return name


def _poll_index(ctx, table: str, index: str, want: int) -> None:
    """A GSI is updated asynchronously, so poll it to the expected cardinality."""
    import time

    deadline = time.monotonic() + 120.0
    last = None
    while time.monotonic() < deadline:
        last = ctx.client("dynamodb").scan(TableName=table, IndexName=index,
                                           Select="COUNT")["Count"]
        if last == want:
            return
        time.sleep(2.0)
    raise AssertionError(f"index {index!r} held {last!r} items, expected {want} within 120s")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
