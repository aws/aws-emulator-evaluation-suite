"""describe-stream-exclusive-start-shard-id-off-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-stream-exclusive-start-shard-id-off-pattern-rejected"
GROUP = "input-validation"
SERVICES = ["kinesis"]


def _refusal(call):
    """Run ``call`` and return its (code, message); an accepted call is itself a failure."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call was accepted where a refusal was expected")


def _await_active(kinesis, name, budget_s=180.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {status!r} for {budget_s}s, expected ACTIVE")
        time.sleep(2)


def _drop_stream(kinesis, name):
    """Delete the stream and wait until DescribeStreamSummary no longer finds it."""
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeStream refuses an ExclusiveStartShardId outside [a-zA-Z0-9_.-]+ with
    ValidationException, while the first shard's own id pages on to exactly the second shard."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-startshard-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=2,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    _await_active(kinesis, name)

    full = kinesis.describe_stream(StreamName=name)["StreamDescription"]
    ids = [s["ShardId"] for s in full["Shards"]]
    assert len(ids) == 2, f"expected the 2 shards the stream was created with, got {ids!r}"
    assert full["HasMoreShards"] is False, "a 2-shard stream described in full reports more shards"
    first, second = sorted(ids)

    off_pattern = f"{first}/x"
    got = _refusal(
        lambda: kinesis.describe_stream(StreamName=name, ExclusiveStartShardId=off_pattern)
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{off_pattern}' at 'exclusiveStartShardId' failed "
        "to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    )
    assert got == expected, f"off-pattern ExclusiveStartShardId: expected {expected!r}, got {got!r}"

    after_first = kinesis.describe_stream(StreamName=name, ExclusiveStartShardId=first)[
        "StreamDescription"
    ]
    rest = [s["ShardId"] for s in after_first["Shards"]]
    assert rest == [second], f"shards after {first!r} were {rest!r}, expected only [{second!r}]"
    assert after_first["HasMoreShards"] is False, (
        "the page after the first shard holds the last shard, yet HasMoreShards is true"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
