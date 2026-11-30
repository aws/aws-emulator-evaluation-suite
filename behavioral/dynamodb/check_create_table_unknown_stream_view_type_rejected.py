"""create-table-unknown-stream-view-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-unknown-stream-view-type-rejected"
GROUP = "streams"
SERVICES = ["dynamodb"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete ``name`` if it exists and wait until it is gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _create(ddb, name: str, view: str):
    return ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "orderId", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "orderId", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": view},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable with a StreamViewType outside NEW_IMAGE, OLD_IMAGE, NEW_AND_OLD_IMAGES and
    KEYS_ONLY is refused and leaves no table; the same table with NEW_AND_OLD_IMAGES gets a stream.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-behav-svt-")
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))

    got = _refusal(lambda: _create(ddb, name, "NEW_IMAGES"))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'NEW_IMAGES' at 'streamSpecification.streamViewType' "
        "failed to satisfy constraint: Member must satisfy enum value set: "
        "[OLD_IMAGE, KEYS_ONLY, NEW_AND_OLD_IMAGES, NEW_IMAGE]",
    )
    assert got == want, f"a near-miss StreamViewType answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=name))
    assert absent == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {name} not found",
    ), f"after the refused create DescribeTable answered {absent!r}, expected not-found"

    _create(ddb, name, "NEW_AND_OLD_IMAGES")
    deadline = time.monotonic() + 180
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"table never reached ACTIVE: {table['TableStatus']!r}")
        time.sleep(2)
    spec = table.get("StreamSpecification")
    assert spec == {"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"}, (
        f"DescribeTable reports StreamSpecification {spec!r}"
    )
    stream_arn = table.get("LatestStreamArn", "")
    prefix = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}/stream/"
    assert stream_arn.startswith(prefix) and len(stream_arn) > len(prefix), (
        f"LatestStreamArn has the wrong shape: {len(stream_arn)} chars, "
        f"prefix match {stream_arn.startswith(prefix)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
