"""ddb-wf-select-count-with-projection-expression-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-select-count-with-projection-expression-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Select=COUNT together with a ProjectionExpression is rejected on Query exactly as on Scan.

    Asking for only a count and also for specific attributes is contradictory; each parameter
    stays legal when the other is absent.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)
    key_id = _ITEMS[0][0]
    values = {":id": {"S": key_id}}

    response = _client_error(lambda: ddb.query(
        TableName=name, KeyConditionExpression="id = :id", ExpressionAttributeValues=values,
        Select="COUNT", ProjectionExpression="id", ConsistentRead=True))
    error = response.get("Error", {})
    assert error.get("Code") == "ValidationException", (
        f"Select=COUNT with a ProjectionExpression on Query raised {error.get('Code')!r}, "
        f"expected 'ValidationException'"
    )
    expected_message = (
        "1 validation error detected: Cannot specify the ProjectionExpression when choosing to "
        "get only the Count"
    )
    assert error.get("Message") == expected_message, (
        f"expected the message {expected_message!r}, got {error.get('Message')!r}"
    )

    # The effect is absent: the contradictory request produced no reading of any kind.
    assert ddb.query(TableName=name, KeyConditionExpression="id = :id",
                     ExpressionAttributeValues=values, Select="COUNT",
                     ConsistentRead=True)["Count"] == 1, (
        f"an independent Select=COUNT query for {key_id!r} no longer reports 1 after the "
        f"rejected query"
    )

    # Positive control 1: Select=COUNT alone.
    counted = ddb.query(TableName=name, KeyConditionExpression="id = :id",
                        ExpressionAttributeValues=values, Select="COUNT", ConsistentRead=True)
    assert counted["Count"] == 1, (
        f"the Select=COUNT control returned {counted['Count']!r}, expected 1"
    )
    assert "Items" not in counted, (
        f"the Select=COUNT control returned Items {counted.get('Items')!r}, which a count-only "
        f"query must not"
    )
    # Positive control 2: the ProjectionExpression alone.
    projected = ddb.query(TableName=name, KeyConditionExpression="id = :id",
                          ExpressionAttributeValues=values, ProjectionExpression="id",
                          ConsistentRead=True)
    assert [sorted(i) for i in projected["Items"]] == [["id"]], (
        f"the ProjectionExpression control returned {[sorted(i) for i in projected['Items']]!r}, "
        f"expected id-only on the item -- each parameter is legal on its own"
    )


def _client_error(fn):
    """Call fn() and return its botocore error response; an unexpected success raises."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the call SUCCEEDED; real AWS rejects it, got {result!r}")


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-sel-")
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
