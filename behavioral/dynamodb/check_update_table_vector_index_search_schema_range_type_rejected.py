"""update-table-vector-index-search-schema-range-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-vector-index-search-schema-range-type-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_SETTLE_BUDGET_S = 900.0
_INDEX = "filtered-ix"


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; an accepted call raises instead."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {result!r}")


def _drop_table(ddb, table):
    """Delete ``table``, backing off while an index change still holds it; gone is success."""

    def undo() -> None:
        pause = 5.0
        for attempt in range(10):
            try:
                ddb.delete_table(TableName=table)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ResourceInUseException" or attempt == 9:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)

    return undo


def _poll(read, settled, what):
    """Re-read until ``settled(value)`` holds and return that value; raise past the budget."""
    deadline = time.monotonic() + _SETTLE_BUDGET_S
    pause = 2.0
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {_SETTLE_BUDGET_S}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _with_role(role):
    return dict(
        AttributeDefinitions=[
            {"AttributeName": "id", "AttributeType": "S"},
            {"AttributeName": "genre", "AttributeType": "S"},
        ],
        VectorIndexUpdates=[{
            "Create": {
                "IndexName": _INDEX,
                "VectorAttribute": {"AttributeName": "vec"},
                "Dimensions": 3,
                "DistanceFunction": "DOT_PRODUCT",
                "Projection": {"ProjectionType": "KEYS_ONLY"},
                "SearchSchema": [{"AttributeName": "genre", "SearchSchemaElementType": role}],
            }
        }],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses a vector index SearchSchema element typed RANGE, outside HASH and
    INLINE_FILTER, adding no index; the same element typed INLINE_FILTER is accepted and stored.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-vssr-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ddb.put_item(
        TableName=table,
        Item={
            "id": {"S": "seed"},
            "genre": {"S": "jazz"},
            "vec": {"L": [{"N": "0.5"}, {"N": "0.25"}, {"N": "1"}]},
        },
    )

    got = _refusal(lambda: ddb.update_table(TableName=table, **_with_role("RANGE")))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'RANGE' at "
        "'vectorIndexUpdates.1.member.create.searchSchema.1.member.searchSchemaElementType' "
        "failed to satisfy constraint: Member must satisfy enum value set: [HASH, INLINE_FILTER]",
    )
    assert got == want, f"SearchSchemaElementType RANGE: expected {want!r}, got {got!r}"

    after_refusal = ddb.describe_table(TableName=table)["Table"]
    assert not after_refusal.get("VectorIndexes"), (
        f"the refused Create left a vector index behind: {after_refusal.get('VectorIndexes')!r}"
    )

    accepted = ddb.update_table(TableName=table, **_with_role("INLINE_FILTER"))
    echoed = [v.get("IndexName") for v in accepted["TableDescription"].get("VectorIndexes") or []]
    assert echoed == [_INDEX], f"UpdateTable with an INLINE_FILTER element described {echoed!r}"

    def _index():
        found = [
            v for v in ddb.describe_table(TableName=table)["Table"].get("VectorIndexes") or []
            if v.get("IndexName") == _INDEX
        ]
        return found[0] if found else None

    # An index still in resource allocation refuses its own delete; wait until it has left it.
    settled = _poll(
        _index,
        lambda v: v is not None and (v.get("Backfilling") is True or v.get("IndexStatus") == "ACTIVE"),
        "the filtered vector index never left resource allocation",
    )
    stored = settled.get("SearchSchema")
    assert stored == [{"AttributeName": "genre", "SearchSchemaElementType": "INLINE_FILTER"}], (
        f"DescribeTable stored SearchSchema {stored!r}"
    )

    ddb.update_table(TableName=table, VectorIndexUpdates=[{"Delete": {"IndexName": _INDEX}}])
    final = _poll(
        lambda: ddb.describe_table(TableName=table)["Table"],
        lambda t: not t.get("VectorIndexes") and t["TableStatus"] == "ACTIVE",
        "the filtered vector index was not removed",
    )
    assert final["TableStatus"] == "ACTIVE", f"table ended {final['TableStatus']!r}, expected ACTIVE"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
