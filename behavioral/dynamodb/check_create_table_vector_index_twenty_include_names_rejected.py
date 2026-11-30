"""create-table-vector-index-twenty-include-names-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-vector-index-twenty-include-names-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_SETTLE_BUDGET_S = 600.0


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; an accepted call raises instead."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {result!r}")


def _drop_table(ddb, table):
    """Delete ``table``, backing off while its index build still holds it; gone is success."""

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


def _table_spec(name, projected):
    return dict(
        TableName=name,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": "wide-ix",
            "VectorAttribute": {"AttributeName": "vec"},
            "Dimensions": 2,
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": projected},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable refuses a vector index INCLUDE projection of 20 names, as the 20-attribute limit
    counts one more, and creates no table; the same table with 19 names is created and described.
    """
    ddb = ctx.client("dynamodb")
    names = [f"col{i:02d}" for i in range(20)]

    refused_table = ctx.unique_name("sim2real-behav-vwide-")
    ctx.on_cleanup(_drop_table(ddb, refused_table))
    got = _refusal(lambda: ddb.create_table(**_table_spec(refused_table, names)))
    want = (
        "ValidationException",
        "One or more parameter values were invalid: Number of projected attributes for a vector "
        "index exceeds limit of 20, number of projected attributes:21",
    )
    assert got == want, f"CreateTable with 20 vector NonKeyAttributes: expected {want!r}, got {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=refused_table))
    want_absent = (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {refused_table} not found",
    )
    assert absent == want_absent, f"the refused CreateTable left a table: {absent!r}"

    created_table = ctx.unique_name("sim2real-behav-vwide-")
    ddb.create_table(**_table_spec(created_table, names[:19]))
    ctx.on_cleanup(_drop_table(ddb, created_table))

    deadline = time.monotonic() + _SETTLE_BUDGET_S
    while True:
        tbl = ddb.describe_table(TableName=created_table)["Table"]
        indexes = tbl.get("VectorIndexes") or []
        if tbl["TableStatus"] == "ACTIVE" and indexes and indexes[0].get("IndexStatus") == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the 19-name vector table did not settle ACTIVE: {tbl!r}")
        time.sleep(3.0)
    projection = indexes[0]["Projection"]
    assert [v["IndexName"] for v in indexes] == ["wide-ix"], f"described indexes {indexes!r}"
    assert projection.get("ProjectionType") == "INCLUDE", f"stored projection {projection!r}"
    assert sorted(projection.get("NonKeyAttributes") or []) == names[:19], (
        f"stored NonKeyAttributes {projection.get('NonKeyAttributes')!r}, expected col00..col18"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
