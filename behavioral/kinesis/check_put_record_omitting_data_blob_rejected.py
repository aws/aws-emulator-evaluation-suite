"""put-record-omitting-data-blob-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-omitting-data-blob-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_NULL_DATA = (
    "ValidationException",
    "1 validation error detected: Value null at 'data' failed to satisfy constraint: "
    "Member must not be null",
)


def _gone_or_raise(undo, *missing: str):
    """A cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _drop_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _refused(fn) -> tuple[str, str]:
    """(code, message) of a call that must fail; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted but must be refused; it returned {got!r}")


def _accepted_put(kin, **request) -> dict:
    """PutRecord on a stream that just turned ACTIVE, retried while the shard is not yet routable."""
    for attempt in range(8):
        try:
            return kin.put_record(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2.0, 0.25 * 2**attempt))
    raise AssertionError("unreachable")


def _shard_contents(kin, arn: str) -> set:
    """Every (PartitionKey, Data) pair stored on the stream's only shard, from TRIM_HORIZON."""
    shards = kin.list_shards(StreamARN=arn)["Shards"]
    assert len(shards) == 1, f"a one-shard stream listed {len(shards)} shards"
    it = kin.get_shard_iterator(
        StreamARN=arn, ShardId=shards[0]["ShardId"], ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    pairs: set = set()
    for _ in range(15):
        page = kin.get_records(StreamARN=arn, ShardIterator=it, Limit=100)
        pairs.update((r["PartitionKey"], r["Data"]) for r in page["Records"])
        it = page.get("NextShardIterator")
        if not it or (not page["Records"] and page.get("MillisBehindLatest") == 0):
            break
        time.sleep(0.3)
    return pairs


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecord without its Data member fails ValidationException and stores nothing, while a
    zero-length Data blob, its legal neighbour, is stored and read back as an empty record.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecord.html
    """
    kin = ctx.client("kinesis")
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-kdata-")

    kin.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_or_raise(lambda: _drop_stream(kin, name), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    payload = f"{name}-with-data".encode()
    first = _accepted_put(kin, StreamARN=arn, PartitionKey="carries-data", Data=payload)
    assert first["SequenceNumber"].isdigit(), f"control PutRecord sequence number {first!r}"

    empty = kin.put_record(StreamARN=arn, PartitionKey="empty-data", Data=b"")
    assert empty["SequenceNumber"].isdigit(), f"zero-length PutRecord sequence number {empty!r}"
    assert empty["ShardId"] == first["ShardId"], (
        f"the one-shard stream placed two records on {first['ShardId']!r} and {empty['ShardId']!r}"
    )

    got = _refused(lambda: unchecked.put_record(StreamARN=arn, PartitionKey="no-data"))
    assert got == _NULL_DATA, f"PutRecord with no Data member gave {got!r}, expected {_NULL_DATA!r}"

    expected = {("carries-data", payload), ("empty-data", b"")}
    deadline = time.monotonic() + 60.0
    stored = _shard_contents(kin, arn)
    while not expected <= stored and time.monotonic() < deadline:
        time.sleep(1.0)
        stored = _shard_contents(kin, arn)
    assert stored == expected, (
        f"the shard holds {sorted(stored)!r}; expected exactly the two accepted records "
        f"{sorted(expected)!r} and nothing under the refused call's partition key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
