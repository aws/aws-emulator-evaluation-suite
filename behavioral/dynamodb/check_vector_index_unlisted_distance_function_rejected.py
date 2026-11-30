"""vector-index-unlisted-distance-function-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vector-index-unlisted-distance-function-rejected"
GROUP = "vector-index-validation"
SERVICES = ["dynamodb"]


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` once it is ACTIVE and wait until it is gone; absent already is fine."""
    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status != "DELETING":
        ddb.get_waiter("table_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )
        ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _create_args(name: str, distance: str) -> dict:
    return {
        "TableName": name,
        "KeySchema": [{"AttributeName": "doc", "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": "doc", "AttributeType": "S"}],
        "BillingMode": "PAY_PER_REQUEST",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
        "VectorIndexes": [
            {
                "IndexName": "near",
                "VectorAttribute": {"AttributeName": "vec"},
                "Dimensions": 4,
                "DistanceFunction": distance,
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable refuses a vector index whose DistanceFunction is not one of COSINE,
    DOT_PRODUCT or EUCLIDEAN, matched case-sensitively, and creates no table; the same
    request naming EUCLIDEAN creates the table with that distance function."""
    ddb = ctx.client("dynamodb")
    rejected = ctx.unique_name("sim2real-vdf-bad-")
    lowered = ctx.unique_name("sim2real-vdf-low-")
    accepted = ctx.unique_name("sim2real-vdf-ok-")

    # Registered before the refused calls: a target that wrongly accepts them still cleans up.
    ctx.on_cleanup(lambda n=rejected: _drop_table(ddb, n))
    got = _refusal(lambda: ddb.create_table(**_create_args(rejected, "MANHATTAN")))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'MANHATTAN' at 'vectorIndexes.1.member.distanceFunction'"
        " failed to satisfy constraint: Member must satisfy enum value set:"
        " [DOT_PRODUCT, COSINE, EUCLIDEAN]",
    )
    assert got == want, f"an unlisted distance function gave {got!r}, expected {want!r}"

    ctx.on_cleanup(lambda n=lowered: _drop_table(ddb, n))
    got = _refusal(lambda: ddb.create_table(**_create_args(lowered, "euclidean")))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'euclidean' at 'vectorIndexes.1.member.distanceFunction'"
        " failed to satisfy constraint: Member must satisfy enum value set:"
        " [DOT_PRODUCT, COSINE, EUCLIDEAN]",
    )
    assert got == want, f"a lower-case distance function gave {got!r}, expected {want!r}"

    for name in (rejected, lowered):
        got = _refusal(lambda n=name: ddb.describe_table(TableName=n))
        want = ("ResourceNotFoundException", f"Requested resource not found: Table: {name} not found")
        assert got == want, f"after the refused CreateTable, DescribeTable gave {got!r}, expected {want!r}"

    ddb.create_table(**_create_args(accepted, "EUCLIDEAN"))
    ctx.on_cleanup(lambda n=accepted: _drop_table(ddb, n))
    ddb.get_waiter("table_exists").wait(
        TableName=accepted, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    table = ddb.describe_table(TableName=accepted)["Table"]
    assert table["TableStatus"] == "ACTIVE", f"the control table settled at {table['TableStatus']!r}"
    indexes = table.get("VectorIndexes")
    assert isinstance(indexes, list) and len(indexes) == 1, (
        f"the control table describes vector indexes {indexes!r}, expected exactly one"
    )
    seen = (indexes[0]["IndexName"], indexes[0]["DistanceFunction"], indexes[0]["Dimensions"])
    assert seen == ("near", "EUCLIDEAN", 4), (
        f"the control index was described as {seen!r}, expected ('near', 'EUCLIDEAN', 4)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
