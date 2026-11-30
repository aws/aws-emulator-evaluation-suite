"""update-table-vector-index-unknown-distance-function-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-vector-index-unknown-distance-function-rejected"
GROUP = "vector-index-validation"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted but should have been refused: {out!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    """Delete the table once it is settled and wait until it is gone."""
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


INDEX_WAIT_S = 240


def _vector_index(name: str, metric: str) -> dict:
    return {
        "IndexName": name,
        "VectorAttribute": {"AttributeName": "embedding"},
        "Dimensions": 4,
        "DistanceFunction": metric,
        "Projection": {"ProjectionType": "KEYS_ONLY"},
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses a vector index whose DistanceFunction is outside COSINE, DOT_PRODUCT and
    EUCLIDEAN, case included, and adds no index; the table keeps its EUCLIDEAN index unchanged.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-vecdist-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[_vector_index("nearest", "EUCLIDEAN")],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # Positive control: an allowed DistanceFunction is accepted and reported back.
    deadline = time.monotonic() + INDEX_WAIT_S
    indexes = ddb.describe_table(TableName=table)["Table"].get("VectorIndexes", [])
    assert [v["IndexName"] for v in indexes] == ["nearest"], f"the table reports vector indexes {indexes!r}"
    while indexes[0]["IndexStatus"] != "ACTIVE":
        assert time.monotonic() < deadline, f"the vector index stayed {indexes[0]['IndexStatus']!r}"
        time.sleep(5)
        indexes = ddb.describe_table(TableName=table)["Table"]["VectorIndexes"]
    assert indexes[0]["DistanceFunction"] == "EUCLIDEAN", (
        f"the index reports DistanceFunction {indexes[0]['DistanceFunction']!r}"
    )
    before = indexes

    for metric in ("MANHATTAN", "euclidean"):
        got = _refusal(lambda m=metric: ddb.update_table(
            TableName=table, VectorIndexUpdates=[{"Create": _vector_index("second", m)}]
        ))
        assert got == (
            "ValidationException",
            f"1 validation error detected: Value '{metric}' at "
            "'vectorIndexUpdates.1.member.create.distanceFunction' failed to satisfy constraint: "
            "Member must satisfy enum value set: [DOT_PRODUCT, COSINE, EUCLIDEAN]",
        ), f"DistanceFunction {metric!r} answered {got!r}"

    after = ddb.describe_table(TableName=table)["Table"]
    assert after["TableStatus"] == "ACTIVE", f"the refused updates left the table {after['TableStatus']!r}"
    assert after.get("VectorIndexes") == before, (
        f"the refused updates changed the vector indexes from {before!r} to {after.get('VectorIndexes')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
