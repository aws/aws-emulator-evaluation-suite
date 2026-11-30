"""ddb-wf-get-item-missing-sort-key-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-wf-get-item-missing-sort-key-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetItem with only the partition key of a composite-key table is rejected outright, not answered with a partial match or an empty response indistinguishable from a real miss.

    The rejection leaves no trace -- the table still holds every seeded item -- and a genuine miss on a full key still reads back cleanly, which is what makes this a schema check and not a disguised miss.
    """
    ddb = ctx.client("dynamodb")
    name = _seed(ctx)

    code, message = _error_code_and_message(
        lambda: ddb.get_item(TableName=name, Key={"id": {"S": "web-001"}})
    )
    expected_message = "The provided key element does not match the schema"
    assert (code, message) == ("ValidationException", expected_message), (
        f"GetItem with a partial key raised {(code, message)!r}, expected "
        f"('ValidationException', {expected_message!r}) -- an empty response would be "
        f"indistinguishable from a real miss"
    )

    # The effect is absent: no item leaked out of the rejected read, and none was consumed.
    assert ddb.scan(TableName=name, Select="COUNT", ConsistentRead=True)["Count"] == len(_ITEMS), (
        f"the table no longer holds {len(_ITEMS)} items after the rejected GetItem"
    )

    # Positive control 1: the FULL composite key resolves the item.
    full = ddb.get_item(TableName=name, ConsistentRead=True, Key={
        "id": {"S": "web-001"}, "timestamp": {"S": "2024-01-15T10:00:00Z"}})
    assert full["Item"]["workflowId"]["S"] == "wf-alpha", (
        f"the full-key control read back {full.get('Item')!r}, expected the seeded wf-alpha item"
    )
    # Positive control 2: a full key that does not exist is a MISS, not an error.
    miss = ddb.get_item(TableName=name, ConsistentRead=True, Key={
        "id": {"S": "web-001"}, "timestamp": {"S": "1999-01-01T00:00:00Z"}})
    assert "Item" not in miss, (
        f"a well-formed key for an absent item returned {miss.get('Item')!r}; a miss must be an "
        f"absent Item, which is what makes the rejection above a SCHEMA check and not a miss"
    )


def _error_code_and_message(fn) -> tuple[str, str]:
    """The AWS error code and message fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _seed(ctx) -> str:
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddbwf-pkey-")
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
