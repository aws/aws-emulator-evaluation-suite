"""describe-stream-limit-outside-one-to-ten-thousand-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-stream-limit-outside-one-to-ten-thousand-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]


def _refused_with(call):
    """Return (code, message) for the refusal; raise if ``call`` succeeds."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _drop_stream(kinesis, stream: str) -> None:
    """DeleteStream, then wait for the stream to disappear; only not-found counts as gone."""
    try:
        kinesis.delete_stream(StreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _listed_shards(kinesis, stream: str) -> list:
    """Sorted ListShards ids; ListShards may answer not-found briefly after the stream turns ACTIVE."""
    for attempt in range(8):
        try:
            return sorted(s["ShardId"] for s in kinesis.list_shards(StreamName=stream)["Shards"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(2 ** attempt / 4)
    raise AssertionError("unreachable")


def _limit_message(value: int) -> str:
    return (
        f"1 validation error detected: Value '{value}' at 'limit' failed to satisfy constraint: "
        + ("Member must have value greater than or equal to 1" if value < 1
           else "Member must have value less than or equal to 10000")
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeStream pages shards by a Limit of 1 to 10000: 1 returns one shard and more to come,
    10000 returns every shard, and 0 or 10001 is refused naming the violated bound.
    """
    kinesis = ctx.client("kinesis", config=Config(parameter_validation=False))
    stream = ctx.unique_name("sim2real-kin-dslimit-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=2, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda s=stream: _drop_stream(kinesis, s))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    listed = _listed_shards(kinesis, stream)
    assert len(listed) == 2, f"a two-shard stream listed {listed!r}"

    one = kinesis.describe_stream(StreamName=stream, Limit=1)["StreamDescription"]
    assert [s["ShardId"] for s in one["Shards"]] == listed[:1], (
        f"Limit=1 returned shards {[s['ShardId'] for s in one['Shards']]!r}, expected {listed[:1]!r}"
    )
    assert one["HasMoreShards"] is True, f"Limit=1 of two shards gave HasMoreShards={one['HasMoreShards']!r}"

    top = kinesis.describe_stream(StreamName=stream, Limit=10000)["StreamDescription"]
    assert sorted(s["ShardId"] for s in top["Shards"]) == listed, (
        f"Limit=10000 returned {[s['ShardId'] for s in top['Shards']]!r}, expected {listed!r}"
    )
    assert top["HasMoreShards"] is False, f"Limit=10000 gave HasMoreShards={top['HasMoreShards']!r}"

    for bad in (0, 10001):
        got = _refused_with(lambda v=bad: kinesis.describe_stream(StreamName=stream, Limit=v))
        want = ("ValidationException", _limit_message(bad))
        assert got == want, f"Limit={bad} answered {got!r}, expected {want!r}"

    status = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert (status["StreamStatus"], status["OpenShardCount"]) == ("ACTIVE", 2), (
        f"after the refusals the stream read {status['StreamStatus']!r} with "
        f"{status['OpenShardCount']!r} open shards, expected ACTIVE with 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
