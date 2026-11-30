"""get-shard-iterator-shard-id-with-slash-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-shard-iterator-shard-id-with-slash-rejected"
GROUP = "iterators"
SERVICES = ["kinesis"]


def _error_of(call):
    """The (Code, Message) pair a refused ``call`` carries; an accepted call fails the check."""
    try:
        returned = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, returning {returned!r}")


def _remove(kinesis, stream: str) -> None:
    try:
        kinesis.delete_stream(StreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _payloads(kinesis, iterator: str, want: int) -> list:
    """Payloads read along ``iterator`` until ``want`` arrived (bounded: records surface shortly)."""
    seen: list = []
    for _ in range(20):
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(bytes(r["Data"]) for r in page["Records"])
        if len(seen) >= want:
            return seen
        iterator = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"only {seen!r} became readable, expected {want} record(s)")


def _when_writable(call):
    """Run ``call``, retrying the not-found a just-ACTIVE stream may still answer on its write path."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(0.25 * 2 ** attempt)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetShardIterator refuses a ShardId holding a character outside [a-zA-Z0-9_.-], while the
    listed shard id is accepted and its iterator reads back what was written.
    """
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-kin-shardpat-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda s=stream: _remove(kinesis, s))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shard_id = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"][0]["ShardId"]
    _when_writable(lambda: kinesis.put_record(StreamName=stream, Data=b"one", PartitionKey="k1"))
    kinesis.put_record(StreamName=stream, Data=b"two", PartitionKey="k1")

    ok = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    read = _payloads(kinesis, ok, 2)
    assert read == [b"one", b"two"], f"TRIM_HORIZON on the listed shard read {read!r}"

    slashed = shard_id.replace("-", "/", 1)
    got = _error_of(lambda: kinesis.get_shard_iterator(
        StreamName=stream, ShardId=slashed, ShardIteratorType="TRIM_HORIZON"
    ))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{slashed}' at 'shardId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    )
    assert got == expected, f"ShardId {slashed!r} answered {got!r}, expected {expected!r}"

    retry = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    reread = _payloads(kinesis, retry, 2)
    assert reread == [b"one", b"two"], f"after the refusal the shard read {reread!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
