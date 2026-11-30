"""ddb-wf-table-name-differing-only-in-case-is-a-separate-table."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-wf-table-name-differing-only-in-case-is-a-separate-table"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb"]

_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)

_SCHEMA = {
    "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"},
                  {"AttributeName": "timestamp", "KeyType": "RANGE"}],
    "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"},
                             {"AttributeName": "timestamp", "AttributeType": "S"}],
    "BillingMode": "PAY_PER_REQUEST",
}


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Table names are case-sensitive: a name differing only in case creates a separate, empty table.

    The seeded table keeps its items, an unused case variant is not found, and only the exact name conflicts.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html
    """
    ddb = ctx.client("dynamodb")
    base = ctx.unique_name("sim2real-ddbwf-case-")
    lower, upper, unused = f"{base}-estate", f"{base}-ESTATE", f"{base}-Estate"

    _create(ctx, lower)
    for item_id, stamp, workflow, status in _ITEMS:
        ddb.put_item(TableName=lower, Item={
            "id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status},
        })
    before = _read_all(ctx, lower)
    assert len(before) == len(_ITEMS), (
        f"the seeded table holds {len(before)} items, expected {len(_ITEMS)}"
    )
    lower_id = ddb.describe_table(TableName=lower)["Table"]["TableId"]

    # A case variant that was never created does not resolve to the existing table.
    got = _error(lambda: ddb.describe_table(TableName=unused))
    assert got == ("ResourceNotFoundException",
                   f"Requested resource not found: Table: {unused} not found"), (
        f"DescribeTable on the never-created case variant gave {got!r}"
    )

    # The upper-case variant is a distinct name, so CreateTable succeeds.
    _create(ctx, upper)
    upper_desc = ddb.describe_table(TableName=upper)["Table"]
    assert upper_desc["TableName"] == upper, (
        f"the new table reports name {upper_desc['TableName']!r}, expected {upper!r}"
    )
    assert upper_desc["TableId"] != lower_id, (
        "the case-variant table shares the seeded table's TableId; it must be a separate table"
    )
    assert _read_all(ctx, upper) == {}, (
        f"the case-variant table holds {_read_all(ctx, upper)!r}; a new table must be empty"
    )
    after = _read_all(ctx, lower)
    assert after == before, (
        f"the seeded table reads {after!r} after the case-variant create, expected {before!r}"
    )

    # The conflict is on the exact name: re-creating the upper-case table is refused.
    got = _error(lambda: ddb.create_table(TableName=upper, Tags=[{"Key": "sim2real", "Value": CHECK}],
                                          **_SCHEMA))
    assert got == ("ResourceInUseException", f"Table already exists: {upper}"), (
        f"re-creating the exact upper-case name gave {got!r}"
    )
    ddb.put_item(TableName=upper, Item={"id": {"S": "web-009"}, "timestamp": {"S": "t"},
                                        "workflowId": {"S": "wf-gamma"}, "status": {"S": "new"}})
    assert _read_all(ctx, lower) == before, (
        "a write to the case-variant table changed the seeded table's contents"
    )
    assert list(_read_all(ctx, upper)) == [("web-009", "t")], (
        f"the case-variant table holds {_read_all(ctx, upper)!r}, expected only its own write"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _create(ctx, name: str) -> None:
    ddb = ctx.client("dynamodb")
    ddb.create_table(TableName=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **_SCHEMA)
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 250})


def _read_all(ctx, table: str) -> dict:
    out: dict = {}
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            out[(item["id"]["S"], item["timestamp"]["S"])] = (
                item["workflowId"]["S"], item["status"]["S"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
