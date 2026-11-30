"""create-table-vector-search-schema-unknown-element-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-vector-search-schema-unknown-element-type-rejected"
GROUP = "vector-indexes"
SERVICES = ["dynamodb"]

_KEY = [{"AttributeName": "id", "KeyType": "HASH"}]
_ATTRS = [{"AttributeName": "id", "AttributeType": "S"},
          {"AttributeName": "colour", "AttributeType": "S"}]


def _index(element_type: str) -> list[dict]:
    """One vector index over ``vec`` whose search schema names ``colour`` with ``element_type``."""
    return [{
        "IndexName": "by-vec",
        "VectorAttribute": {"AttributeName": "vec"},
        "Dimensions": 3,
        "DistanceFunction": "DOT_PRODUCT",
        "Projection": {"ProjectionType": "KEYS_ONLY"},
        "SearchSchema": [{"AttributeName": "colour", "SearchSchemaElementType": element_type}],
    }]


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop(ddb, name: str) -> None:
    """Delete one table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _until_ready(ddb, name: str) -> dict:
    """Poll DescribeTable until the table and every vector index on it are ACTIVE."""
    seen = None
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        table = ddb.describe_table(TableName=name)["Table"]
        indexes = table.get("VectorIndexes", [])
        seen = (table["TableStatus"], [v.get("IndexStatus") for v in indexes])
        if seen[0] == "ACTIVE" and indexes and all(s == "ACTIVE" for s in seen[1]):
            return table
        time.sleep(2)
    raise AssertionError(f"table or vector index never reached ACTIVE; last seen {seen!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable takes INLINE_FILTER as a vector search schema element type and describes it
    back, but refuses an element type outside HASH and INLINE_FILTER and creates no table.
    """
    ddb = ctx.client("dynamodb")

    kept = ctx.unique_name("sim2real-vecschema-ok-")
    ddb.create_table(
        TableName=kept, KeySchema=_KEY, AttributeDefinitions=_ATTRS,
        BillingMode="PAY_PER_REQUEST", VectorIndexes=_index("INLINE_FILTER"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=kept: _drop(ddb, name))
    described = _until_ready(ddb, kept)["VectorIndexes"]
    schemas = [v.get("SearchSchema") for v in described]
    assert schemas == [[{"AttributeName": "colour", "SearchSchemaElementType": "INLINE_FILTER"}]], (
        f"the vector index search schema was described back as {schemas!r}"
    )

    refused = ctx.unique_name("sim2real-vecschema-bad-")
    got = _refusal(lambda: ddb.create_table(
        TableName=refused, KeySchema=_KEY, AttributeDefinitions=_ATTRS,
        BillingMode="PAY_PER_REQUEST", VectorIndexes=_index("RANGE"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    # Registered in case the target accepted the request despite the refusal assertion below.
    ctx.on_cleanup(lambda name=refused: _drop(ddb, name))
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'RANGE' at "
        "'vectorIndexes.1.member.searchSchema.1.member.searchSchemaElementType' failed to "
        "satisfy constraint: Member must satisfy enum value set: [HASH, INLINE_FILTER]",
    )
    assert got == expected, f"element type 'RANGE': expected {expected!r}, got {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=refused))
    gone = ("ResourceNotFoundException", f"Requested resource not found: Table: {refused} not found")
    assert absent == gone, (
        f"the refused CreateTable left a table behind: expected {gone!r}, got {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
