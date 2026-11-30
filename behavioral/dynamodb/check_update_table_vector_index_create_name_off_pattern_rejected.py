"""update-table-vector-index-create-name-off-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-table-vector-index-create-name-off-pattern-rejected'
GROUP = 'validation'
SERVICES = ['dynamodb']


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


def _create(name: str) -> list:
    return [{"Create": {
        "IndexName": name,
        "VectorAttribute": {"AttributeName": "embedding"},
        "Dimensions": 4,
        "DistanceFunction": "COSINE",
        "Projection": {"ProjectionType": "KEYS_ONLY"},
    }}]


def _vector_indexes(ddb, table: str) -> list:
    return ddb.describe_table(TableName=table)["Table"].get("VectorIndexes", [])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A vector index Create whose IndexName holds a character outside [a-zA-Z0-9_.-] is refused
    on the name pattern, ahead of the table's billing mode; a well-formed name reaches that rule.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-vecname-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    bad = "emb/idx"
    got = _refusal(lambda: ddb.update_table(TableName=table, VectorIndexUpdates=_create(bad)))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at "
        "'vectorIndexUpdates.1.member.create.indexName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    )
    assert got == want, f"IndexName {bad!r}: expected {want!r}, got {got!r}"
    after = _vector_indexes(ddb, table)
    assert after == [], f"the refused Create left a vector index: {after!r}"

    good = "emb_idx.v1"
    got = _refusal(lambda: ddb.update_table(TableName=table, VectorIndexUpdates=_create(good)))
    want = (
        "ValidationException",
        "One or more parameter values were invalid: Vector indexes are only supported for "
        "PAY_PER_REQUEST tables",
    )
    assert got == want, f"well-formed IndexName {good!r}: expected {want!r}, got {got!r}"
    final = ddb.describe_table(TableName=table)["Table"]
    summary = (final["TableStatus"], final.get("BillingModeSummary", {}).get("BillingMode",
               "PROVISIONED"), final.get("VectorIndexes", []))
    assert summary == ("ACTIVE", "PROVISIONED", []), (
        f"the refused Creates changed the table: {summary!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
