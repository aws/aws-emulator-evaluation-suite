"""update-table-gsi-update-index-name-off-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-table-gsi-update-index-name-off-pattern-rejected'
GROUP = 'validation'
SERVICES = ['dynamodb']

_ONE = {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _gsi_state(ddb, table: str) -> tuple[str, list]:
    t = ddb.describe_table(TableName=table)["Table"]
    return t["TableStatus"], [
        (g["IndexName"], g["IndexStatus"], g["ProvisionedThroughput"]["ReadCapacityUnits"],
         g["ProvisionedThroughput"]["WriteCapacityUnits"])
        for g in t.get("GlobalSecondaryIndexes", [])
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GSI Update whose IndexName holds a character outside [a-zA-Z0-9_.-] is refused on the
    pattern and leaves the index as it was; a well-formed name gets past that check to the lookup.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-gsiname-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "id", "AttributeType": "S"},
            {"AttributeName": "shelf", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput=_ONE,
        GlobalSecondaryIndexes=[{
            "IndexName": "by_shelf",
            "KeySchema": [{"AttributeName": "shelf", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "ProvisionedThroughput": _ONE,
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    before = _gsi_state(ddb, table)
    assert before == ("ACTIVE", [("by_shelf", "ACTIVE", 1, 1)]), (
        f"table and index were expected ACTIVE at 1/1 before the update: {before!r}"
    )

    bad = "by shelf"
    got = _refusal(lambda: ddb.update_table(
        TableName=table,
        GlobalSecondaryIndexUpdates=[{"Update": {
            "IndexName": bad,
            "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 2},
        }}],
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at "
        "'globalSecondaryIndexUpdates.1.member.update.indexName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    )
    assert got == want, f"IndexName {bad!r}: expected {want!r}, got {got!r}"

    after = _gsi_state(ddb, table)
    assert after == before, f"the refused update changed the table or index: {after!r}"

    absent = "by.shelf-2"
    got = _refusal(lambda: ddb.update_table(
        TableName=table,
        GlobalSecondaryIndexUpdates=[{"Update": {
            "IndexName": absent,
            "ProvisionedThroughput": {"ReadCapacityUnits": 2, "WriteCapacityUnits": 2},
        }}],
    ))
    want = (
        "ResourceNotFoundException",
        f"Requested resource not found: Index {absent} for table {table}",
    )
    assert got == want, f"well-formed absent IndexName {absent!r}: expected {want!r}, got {got!r}"
    final = _gsi_state(ddb, table)
    assert final == before, f"the update of an absent index changed the table: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
