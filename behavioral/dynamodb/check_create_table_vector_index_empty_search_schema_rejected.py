"""create-table-vector-index-empty-search-schema-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-vector-index-empty-search-schema-rejected"
GROUP = "vector-indexes"
SERVICES = ["dynamodb"]

_INDEX_ACTIVE_DEADLINE_S = 600.0
_SEARCH_VISIBLE_DEADLINE_S = 180.0
_TABLE_GONE_WAIT_S = 300.0
_TEARDOWN_RETRY_DEADLINE_S = 420.0


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table once it is not busy, and wait until DescribeTable no longer finds it."""
    deadline = time.monotonic() + _TEARDOWN_RETRY_DEADLINE_S
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
            time.sleep(min(60, 5 * 2 ** attempt))
    else:
        raise AssertionError("DeleteTable was still refused as in use after 10 attempts")
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": int(_TABLE_GONE_WAIT_S / 2)}
    )


def _vector(*values: float) -> dict:
    return {"L": [{"N": repr(v)} for v in values]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateTable with a vector index whose SearchSchema is an empty list is refused and creates no
    table; one HASH element is accepted, and a search scoped to that partition finds its item.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CreateTable.html
    """
    ddb = ctx.client("dynamodb")
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-ddb-vss-")

    def create(search_schema):
        return raw.create_table(
            TableName=table,
            AttributeDefinitions=[
                {"AttributeName": "docId", "AttributeType": "S"},
                {"AttributeName": "tenant", "AttributeType": "S"},
            ],
            KeySchema=[{"AttributeName": "docId", "KeyType": "HASH"}],
            BillingMode="PAY_PER_REQUEST",
            VectorIndexes=[{
                "IndexName": "by-embedding",
                "VectorAttribute": {"AttributeName": "embedding"},
                "SearchSchema": search_schema,
                "Projection": {"ProjectionType": "KEYS_ONLY"},
                "Dimensions": 3,
                "DistanceFunction": "EUCLIDEAN",
            }],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))

    code, message = _refusal(lambda: create([]))
    expected = (
        "1 validation error detected: Value '[]' at 'vectorIndexes.1.member.searchSchema' failed "
        "to satisfy constraint: Member must have length greater than or equal to 1"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"an empty SearchSchema gave {(code, message)!r}, expected {('ValidationException', expected)!r}"
    )

    code, message = _refusal(lambda: ddb.describe_table(TableName=table))
    absent = f"Requested resource not found: Table: {table} not found"
    assert (code, message) == ("ResourceNotFoundException", absent), (
        f"after the refused create DescribeTable gave {(code, message)!r}, expected "
        f"{('ResourceNotFoundException', absent)!r}"
    )

    create([{"AttributeName": "tenant", "SearchSchemaElementType": "HASH"}])
    deadline = time.monotonic() + _INDEX_ACTIVE_DEADLINE_S
    state = None
    pause = 1.0
    while time.monotonic() < deadline:
        desc = ddb.describe_table(TableName=table)["Table"]
        indexes = desc.get("VectorIndexes", [])
        state = (desc["TableStatus"], [v.get("IndexStatus") for v in indexes])
        if state == ("ACTIVE", ["ACTIVE"]):
            break
        time.sleep(pause)
        pause = min(30.0, pause * 2)
    assert state == ("ACTIVE", ["ACTIVE"]), (
        f"table and vector index status were {state!r} after {_INDEX_ACTIVE_DEADLINE_S}s"
    )
    schema = indexes[0].get("SearchSchema")
    assert schema == [{"AttributeName": "tenant", "SearchSchemaElementType": "HASH"}], (
        f"DescribeTable reports SearchSchema {schema!r}"
    )

    ddb.put_item(TableName=table, Item={
        "docId": {"S": "doc-a"}, "tenant": {"S": "north"}, "embedding": _vector(1.0, 0.0, 0.0)})
    ddb.put_item(TableName=table, Item={
        "docId": {"S": "doc-b"}, "tenant": {"S": "south"}, "embedding": _vector(1.0, 0.0, 0.0)})

    deadline = time.monotonic() + _SEARCH_VISIBLE_DEADLINE_S
    found: list = []
    while time.monotonic() < deadline:
        results = ddb.search_vectors(
            TableName=table,
            IndexName="by-embedding",
            SearchVector=[{"N": "1.0"}, {"N": "0.0"}, {"N": "0.0"}],
            SearchConditionExpression="#t = :t",
            ExpressionAttributeNames={"#t": "tenant"},
            ExpressionAttributeValues={":t": {"S": "north"}},
            TopK=5,
        )["SearchResults"]
        found = sorted(r["Item"]["docId"]["S"] for r in results)
        if found:
            break
        time.sleep(2)
    assert found == ["doc-a"], (
        f"a search scoped to tenant 'north' returned documents {found!r}, expected only doc-a"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
