"""get-shard-iterator-iterator-type-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-shard-iterator-iterator-type-outside-enum-rejected"
GROUP = "shard-iterators"
SERVICES = ["kinesis"]

_ENUM_TAIL = (
    "' at 'shardIteratorType' failed to satisfy constraint: Member must satisfy enum value set: "
    "[AFTER_SEQUENCE_NUMBER, LATEST, AT_TIMESTAMP, AT_SEQUENCE_NUMBER, TRIM_HORIZON]"
)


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


def _drain(kinesis, iterator: str) -> list:
    """Every record from ``iterator`` up to the shard's tip, following empty batches."""
    seen: list = []
    for _ in range(30):
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(r["Data"] for r in page["Records"])
        iterator = page.get("NextShardIterator")
        if iterator is None or (not page["Records"] and page.get("MillisBehindLatest") == 0):
            return seen
        time.sleep(1)
    raise AssertionError(f"the shard was not drained within 30 reads; collected {seen!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetShardIterator refuses an iterator type outside its enum, a lower-case spelling included,
    while TRIM_HORIZON on the same shard reads back exactly the records written."""
    kinesis = ctx.client("kinesis")
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    stream = ctx.unique_name("sim2real-gsi-enum-")

    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}
    )
    ctx.on_cleanup(_drop_stream(kinesis, stream))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shard = _ready_shards(kinesis, stream)[0]["ShardId"]

    payloads = [b"enum-edge-first", b"enum-edge-second"]
    for body in payloads:
        kinesis.put_record(StreamName=stream, Data=body, PartitionKey="enum-edge")

    for spelling in ("trim_horizon", "OLDEST"):
        got = _refusal(lambda s=spelling: unchecked.get_shard_iterator(
            StreamName=stream, ShardId=shard, ShardIteratorType=s
        ))
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{spelling}{_ENUM_TAIL}",
        )
        assert got == want, f"ShardIteratorType={spelling!r}: expected {want!r}, got {got!r}"

    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    read = _drain(kinesis, iterator)
    assert read == payloads, (
        f"a TRIM_HORIZON iterator on the shard read {read!r}, expected exactly {payloads!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
