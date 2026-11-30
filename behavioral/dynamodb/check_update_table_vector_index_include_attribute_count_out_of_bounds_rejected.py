"""update-table-vector-index-include-attribute-count-out-of-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-vector-index-include-attribute-count-out-of-bounds-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_SETTLE_BUDGET_S = 900.0
_INDEX = "include-ix"
_PATH = "vectorIndexUpdates.1.member.create.projection.nonKeyAttributes"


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


def _include(names):
    return [{
        "Create": {
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "vec"},
            "Dimensions": 2,
            "DistanceFunction": "COSINE",
            "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": names},
        }
    }]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses a vector index INCLUDE projection naming 0 or 21 attributes by the model's
    list bounds and 20 by the 20-projected-attribute limit, which counts one beyond the names, all
    adding no index; one naming 19 is accepted and DescribeTable reports those 19 projected.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-behav-vinc-")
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
        Item={"id": {"S": "seed"}, "vec": {"L": [{"N": "1"}, {"N": "0"}]}, "f00": {"S": "x"}},
    )

    nineteen = [f"f{i:02d}" for i in range(19)]
    twenty = nineteen + ["f19"]
    twenty_one = twenty + ["f20"]

    none_named = _refusal(lambda: unchecked.update_table(TableName=table, VectorIndexUpdates=_include([])))
    want_min = (
        "ValidationException",
        f"1 validation error detected: Value '[]' at '{_PATH}' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert none_named == want_min, f"an empty NonKeyAttributes: expected {want_min!r}, got {none_named!r}"

    too_many = _refusal(lambda: unchecked.update_table(TableName=table, VectorIndexUpdates=_include(twenty_one)))
    listed = "[" + ", ".join(twenty_one) + "]"
    want_max = (
        "ValidationException",
        f"1 validation error detected: Value '{listed}' at '{_PATH}' failed to satisfy constraint: "
        "Member must have length less than or equal to 20",
    )
    assert too_many == want_max, f"21 NonKeyAttributes: expected {want_max!r}, got {too_many!r}"

    at_list_max = _refusal(lambda: ddb.update_table(TableName=table, VectorIndexUpdates=_include(twenty)))
    want_projected = (
        "ValidationException",
        "One or more parameter values were invalid: Number of projected attributes for a vector "
        "index exceeds limit of 20, number of projected attributes:21",
    )
    assert at_list_max == want_projected, (
        f"20 NonKeyAttributes: expected {want_projected!r}, got {at_list_max!r}"
    )

    after_refusals = ddb.describe_table(TableName=table)["Table"]
    assert not after_refusals.get("VectorIndexes"), (
        f"a refused Create left a vector index behind: {after_refusals.get('VectorIndexes')!r}"
    )

    accepted = ddb.update_table(TableName=table, VectorIndexUpdates=_include(nineteen))
    echoed = [v.get("IndexName") for v in accepted["TableDescription"].get("VectorIndexes") or []]
    assert echoed == [_INDEX], f"UpdateTable with 19 NonKeyAttributes described indexes {echoed!r}"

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
        "the INCLUDE vector index never left resource allocation",
    )
    projection = settled["Projection"]
    assert projection.get("ProjectionType") == "INCLUDE", f"stored projection type {projection!r}"
    assert sorted(projection.get("NonKeyAttributes") or []) == nineteen, (
        f"stored NonKeyAttributes {projection.get('NonKeyAttributes')!r}, expected f00..f18"
    )

    ddb.update_table(TableName=table, VectorIndexUpdates=[{"Delete": {"IndexName": _INDEX}}])
    final = _poll(
        lambda: ddb.describe_table(TableName=table)["Table"],
        lambda t: not t.get("VectorIndexes") and t["TableStatus"] == "ACTIVE",
        "the INCLUDE vector index was not removed",
    )
    assert final["TableStatus"] == "ACTIVE", f"table ended {final['TableStatus']!r}, expected ACTIVE"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
