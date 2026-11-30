"""put-record-name-and-arn-of-different-streams-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-name-and-arn-of-different-streams-rejected"
GROUP = "stream-addressing"
SERVICES = ["kinesis"]


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _settled(fn):
    """``fn()``, retried with backoff while a stream just reported ACTIVE is not yet found by it."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(min(0.5 * 2**attempt, 4.0))
    raise AssertionError("unreachable: the last attempt either returns or raises")


def _drop_stream(kinesis, name):
    """Delete the stream and wait until DescribeStream no longer finds it."""
    try:
        kinesis.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _one_shard_stream(ctx, kinesis, prefix):
    name = ctx.unique_name(prefix)
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    return name


def _oldest_iterator(kinesis, name):
    """A TRIM_HORIZON iterator on the stream's only shard, once the shard APIs find the stream."""
    shard_id = _settled(lambda: kinesis.list_shards(StreamName=name))["Shards"][0]["ShardId"]
    return _settled(
        lambda: kinesis.get_shard_iterator(
            StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
        )
    )["ShardIterator"]


def _whole_shard(kinesis, name, it, want):
    """Data of every record from ``it`` on, read until ``want`` arrived and the shard is caught up."""
    data = []
    deadline = time.monotonic() + 90
    while True:
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        data.extend(r["Data"] for r in page["Records"])
        it = page["NextShardIterator"]
        if len(data) >= want and not page["Records"] and page["MillisBehindLatest"] == 0:
            return data
        if time.monotonic() > deadline:
            raise AssertionError(f"{name} yielded {len(data)} record(s) of {want} within 90 s")
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """PutRecord naming one stream by StreamName and another by StreamARN is refused and the
    record lands in neither stream, while the same put addressed consistently is stored.
    """
    kinesis = ctx.client("kinesis")
    first = _one_shard_stream(ctx, kinesis, "sim2real-kds-addr-a-")
    second = _one_shard_stream(ctx, kinesis, "sim2real-kds-addr-b-")
    waiter = kinesis.get_waiter("stream_exists")
    for name in (first, second):
        waiter.wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    second_arn = kinesis.describe_stream_summary(StreamName=second)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    first_it = _oldest_iterator(kinesis, first)
    second_it = _oldest_iterator(kinesis, second)

    got = _refusal(
        lambda: kinesis.put_record(
            StreamName=first, StreamARN=second_arn, PartitionKey="mixed", Data=b"misaddressed"
        )
    )
    want = (
        "InvalidArgumentException",
        f"Input stream name {first} doesn't match the inferred name in stream arn {second}",
    )
    assert got == want, f"the misaddressed PutRecord answered {got!r}, expected {want!r}"

    _settled(lambda: kinesis.put_record(StreamName=first, PartitionKey="mixed", Data=b"by-name"))
    _settled(
        lambda: kinesis.put_record(
            StreamName=second, StreamARN=second_arn, PartitionKey="mixed", Data=b"by-arn"
        )
    )

    in_first = _whole_shard(kinesis, first, first_it, 1)
    assert in_first == [b"by-name"], (
        f"the stream named by StreamName holds {in_first!r}, expected only the control b'by-name'"
    )
    in_second = _whole_shard(kinesis, second, second_it, 1)
    assert in_second == [b"by-arn"], (
        f"the stream named by StreamARN holds {in_second!r}, expected only the control b'by-arn'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
