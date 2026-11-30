"""update-table-vector-index-zero-dimensions-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-vector-index-zero-dimensions-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_SETTLE_BUDGET_S = 900.0
_INDEX = "embedding-ix"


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


def _create_action(dimensions):
    return {
        "Create": {
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "vec"},
            "Dimensions": dimensions,
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses a vector index Create with Dimensions 0 by the model's range rule and adds
    nothing, while the same Create with Dimensions 1 is accepted and stored as one dimension.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-behav-vdim0-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    for n in range(3):
        ddb.put_item(
            TableName=table, Item={"id": {"S": f"row-{n}"}, "vec": {"L": [{"N": str(n + 1)}]}}
        )

    got = _refusal(lambda: unchecked.update_table(TableName=table, VectorIndexUpdates=[_create_action(0)]))
    want = (
        "ValidationException",
        "1 validation error detected: Value '0' at 'vectorIndexUpdates.1.member.create.dimensions' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1",
    )
    assert got == want, f"Dimensions 0 on UpdateTable: expected {want!r}, got {got!r}"

    after_refusal = ddb.describe_table(TableName=table)["Table"]
    assert not after_refusal.get("VectorIndexes"), (
        f"the refused Create left a vector index behind: {after_refusal.get('VectorIndexes')!r}"
    )
    assert after_refusal["TableStatus"] == "ACTIVE", (
        f"the refused Create moved the table out of ACTIVE: {after_refusal['TableStatus']!r}"
    )

    accepted = ddb.update_table(TableName=table, VectorIndexUpdates=[_create_action(1)])
    echoed = [
        (v.get("IndexName"), v.get("Dimensions"))
        for v in accepted["TableDescription"].get("VectorIndexes") or []
    ]
    assert echoed == [(_INDEX, 1)], f"UpdateTable with Dimensions 1 described {echoed!r}"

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
        "the one-dimension vector index never left resource allocation",
    )
    assert settled["Dimensions"] == 1, f"DescribeTable stored Dimensions {settled['Dimensions']!r}, not 1"
    assert settled["VectorAttribute"] == {"AttributeName": "vec"}, (
        f"DescribeTable stored VectorAttribute {settled['VectorAttribute']!r}"
    )

    ddb.update_table(TableName=table, VectorIndexUpdates=[{"Delete": {"IndexName": _INDEX}}])
    final = _poll(
        lambda: ddb.describe_table(TableName=table)["Table"],
        lambda t: not t.get("VectorIndexes") and t["TableStatus"] == "ACTIVE",
        "the one-dimension vector index was not removed",
    )
    count = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True)["Count"]
    assert count == 3, f"the table holds {count} items after the index lifecycle, expected 3 ({final['TableStatus']!r})"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
