"""update-table-vector-attribute-name-over-255-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-vector-attribute-name-over-255-rejected"
GROUP = "vector-indexes"
SERVICES = ["dynamodb"]

_INDEX_ACTIVE_DEADLINE_S = 1500.0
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
    """Delete the table once no index is still being built, then wait until it is gone."""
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


def _add_index(ddb, table: str, attribute: str):
    return ddb.update_table(
        TableName=table,
        VectorIndexUpdates=[{"Create": {
            "IndexName": "near-points",
            "VectorAttribute": {"AttributeName": attribute},
            "Projection": {"ProjectionType": "KEYS_ONLY"},
            "Dimensions": 2,
            "DistanceFunction": "DOT_PRODUCT",
        }}],
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateTable adding a vector index whose vector attribute name has 256 characters is refused
    and adds no index; a 255-character name is accepted, and vectors stored under it are searchable.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateTable.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-vattr-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pointId", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pointId", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    longest = "v" * 254 + "x"
    too_long = longest + "y"

    code, message = _refusal(lambda: _add_index(ddb, table, too_long))
    expected = (
        f"1 validation error detected: Value '{too_long}' at "
        "'vectorIndexUpdates.1.member.create.vectorAttribute.attributeName' failed to satisfy "
        "constraint: Member must have length less than or equal to 255"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 256-character vector attribute name gave {(code, message)!r}, expected "
        f"{('ValidationException', expected)!r}"
    )

    unchanged = ddb.describe_table(TableName=table)["Table"]
    assert not unchanged.get("VectorIndexes") and unchanged["TableStatus"] == "ACTIVE", (
        f"after the refused update the table is {unchanged['TableStatus']!r} with vector indexes "
        f"{[v['IndexName'] for v in unchanged.get('VectorIndexes', [])]!r}"
    )

    _add_index(ddb, table, longest)
    deadline = time.monotonic() + _INDEX_ACTIVE_DEADLINE_S
    state = None
    indexes: list = []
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
    stored = indexes[0]["VectorAttribute"]["AttributeName"]
    assert stored == longest, (
        f"DescribeTable reports a vector attribute name of {len(stored)} characters, "
        f"expected the 255-character name"
    )

    ddb.put_item(TableName=table, Item={
        "pointId": {"S": "p-east"}, longest: {"L": [{"N": "1.0"}, {"N": "0.0"}]}})

    deadline = time.monotonic() + _SEARCH_VISIBLE_DEADLINE_S
    found: list = []
    while time.monotonic() < deadline:
        results = ddb.search_vectors(
            TableName=table, IndexName="near-points",
            SearchVector=[{"N": "1.0"}, {"N": "0.0"}], TopK=3,
        )["SearchResults"]
        found = [r["Item"]["pointId"]["S"] for r in results]
        if found:
            break
        time.sleep(2)
    assert found == ["p-east"], f"searching the index returned points {found!r}, expected p-east"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
