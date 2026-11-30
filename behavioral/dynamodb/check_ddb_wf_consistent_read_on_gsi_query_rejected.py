"""ddb-wf-consistent-read-on-gsi-query-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-consistent-read-on-gsi-query-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Query naming an absent index, with ConsistentRead=True added, is refused for the same
    missing-index reason as the flag-free call, not for the flag; the identical flag against the
    table's real GSI is refused instead for consistency, with a different exact message.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)
    alpha = sum(1 for _i, _t, w, _s in _ITEMS if w == "wf-alpha")
    base_query = dict(
        KeyConditionExpression="workflowId = :w",
        ExpressionAttributeValues={":w": {"S": "wf-alpha"}},
    )

    # Positive control: the real GSI, read eventually, answers.
    eventual = ddb.query(TableName=name, IndexName="WorkflowIndex", **base_query)
    assert eventual["Count"] == alpha, (
        f"the eventually consistent GSI query returned {eventual['Count']!r} items, expected {alpha}"
    )

    # Break ONE thing: an index name the table does not have, flag omitted.
    code_absent, msg_absent = _error(lambda: ddb.query(
        TableName=name, IndexName="NoSuchWorkflowIndex", **base_query))
    assert code_absent == "ValidationException", (
        f"querying an absent index raised {code_absent!r}, expected 'ValidationException'"
    )

    # Break the SAME absent index AND add ConsistentRead=True: two independent objections at once.
    code_both, msg_both = _error(lambda: ddb.query(
        TableName=name, IndexName="NoSuchWorkflowIndex", ConsistentRead=True, **base_query))
    assert code_both == "ValidationException", (
        f"an absent index with ConsistentRead=True raised {code_both!r}, expected 'ValidationException'"
    )
    assert msg_both == msg_absent, (
        f"adding ConsistentRead=True to an already-absent index changed the message from "
        f"{msg_absent!r} to {msg_both!r}: a caller fixing only the flag would expect the SAME "
        f"missing-index complaint to persist"
    )

    # Contrast: the REAL index's ConsistentRead flag is refused for consistency, with a different
    # exact message, so the absent-index message above is about resolution, not the flag.
    code_real, msg_real = _error(lambda: ddb.query(
        TableName=name, IndexName="WorkflowIndex", ConsistentRead=True, **base_query))
    assert code_real == "ValidationException", (
        f"a strongly consistent read against the real GSI raised {code_real!r}, expected "
        f"'ValidationException'"
    )
    expected_real_message = "Consistent reads are not supported on global secondary indexes"
    assert msg_real == expected_real_message, (
        f"a strongly consistent read against the real GSI raised message {msg_real!r}, expected "
        f"{expected_real_message!r}"
    )
    assert msg_real != msg_absent, (
        f"the real-index consistency refusal and the absent-index refusal carry the IDENTICAL "
        f"message {msg_real!r}, so a caller could not tell the two failures apart"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-cr-")
    ddb.create_table(
        TableName=name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"},
                   {"AttributeName": "timestamp", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "timestamp", "AttributeType": "S"},
                              {"AttributeName": "workflowId", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        GlobalSecondaryIndexes=[{
            "IndexName": "WorkflowIndex",
            "KeySchema": [{"AttributeName": "workflowId", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})
    for item_id, stamp, workflow, status in _ITEMS:
        ddb.put_item(TableName=name, Item={
            "id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status},
        })
    _poll_index(ctx, name, "WorkflowIndex", len(_ITEMS))
    return name


def _poll_index(ctx, table: str, index: str, want: int) -> None:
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
