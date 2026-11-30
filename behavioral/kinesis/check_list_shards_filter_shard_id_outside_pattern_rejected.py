"""list-shards-filter-shard-id-outside-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-shards-filter-shard-id-outside-pattern-rejected"
GROUP = "shard-listing"
SERVICES = ["kinesis"]


def _drop_stream(kinesis, name: str):
    """Teardown deleting the stream; only its own not-found answer counts as already gone."""

    def drop() -> None:
        try:
            kinesis.delete_stream(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return drop


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ready_shards(kinesis, name: str) -> list:
    """The stream's shards once ListShards serves it; an ACTIVE stream can briefly read as absent."""
    attempt = 0
    while True:
        try:
            return kinesis.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt >= 9:
                raise
        time.sleep(min(2 ** attempt, 8))
        attempt += 1


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AFTER_SHARD_ID filter naming the first shard lists only the second of two shards, while a
    ShardId with a slash or a space, outside [a-zA-Z0-9_.-]+, is refused on validation."""
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-lsfilter-")

    kinesis.create_stream(
        StreamName=stream, ShardCount=2, StreamModeDetails={"StreamMode": "PROVISIONED"}
    )
    ctx.on_cleanup(_drop_stream(kinesis, stream))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shard_ids = sorted(s["ShardId"] for s in _ready_shards(kinesis, stream))
    assert len(shard_ids) == 2, f"a 2-shard stream listed {shard_ids!r}"
    first, second = shard_ids

    after = kinesis.list_shards(
        StreamName=stream, ShardFilter={"Type": "AFTER_SHARD_ID", "ShardId": first}
    )["Shards"]
    assert [s["ShardId"] for s in after] == [second], (
        f"AFTER_SHARD_ID {first!r} listed {[s['ShardId'] for s in after]!r}, expected [{second!r}]"
    )

    for bad in (first.replace("-", "/"), first.replace("-", " ")):
        got = _refusal(lambda b=bad: kinesis.list_shards(
            StreamName=stream, ShardFilter={"Type": "AFTER_SHARD_ID", "ShardId": b}
        ))
        want = ("ValidationException", f"1 validation error detected: Value '{bad}' at "
                "'shardFilter.shardId' failed to satisfy constraint: Member must satisfy regular "
                "expression pattern: [a-zA-Z0-9_.-]+")
        assert got == want, f"ShardFilter ShardId {bad!r}: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
