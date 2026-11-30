"""get-shard-iterator-shard-id-over-128-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-shard-iterator-shard-id-over-128-chars-rejected"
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


def _put_when_addressable(kinesis, name, data, key):
    """PutRecord, retrying the short spell after ACTIVE where the shard is not yet addressable."""
    delay = 1.0
    for _ in range(8):
        try:
            return kinesis.put_record(StreamName=name, Data=data, PartitionKey=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("PutRecord never found the ACTIVE stream after 8 attempts")


def _drain(kinesis, iterator, budget_s=60.0):
    """Follow the iterator until a batch is empty and the reader has caught up."""
    deadline = time.monotonic() + budget_s
    seen = []
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
            return seen
        iterator = page["NextShardIterator"]
        if time.monotonic() > deadline:
            raise AssertionError(f"shard not drained within {budget_s}s; read {len(seen)} records")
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
    """GetShardIterator refuses a ShardId of 129 characters with ValidationException, while the
    shard's own id yields an iterator that reads back the record written to it."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-shardid-len-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    _await_active(kinesis, name)

    shards = kinesis.describe_stream(StreamName=name)["StreamDescription"]["Shards"]
    assert len(shards) == 1, f"expected the one shard the stream was created with, got {len(shards)}"
    shard_id = shards[0]["ShardId"]
    payload = b"shard-id-bound-payload"
    put = _put_when_addressable(kinesis, name, payload, "pk-1")
    assert put["ShardId"] == shard_id, (
        f"record landed on {put['ShardId']!r}, expected the only shard {shard_id!r}"
    )

    too_long = "s" * 129
    got = _refusal(
        lambda: kinesis.get_shard_iterator(
            StreamName=name, ShardId=too_long, ShardIteratorType="TRIM_HORIZON"
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'shardId' failed to satisfy "
        "constraint: Member must have length less than or equal to 128",
    )
    assert got == expected, f"129-character ShardId: expected {expected!r}, got {got!r}"

    # At exactly 128 characters the id passes validation and is looked up as a shard.
    at_limit = "s" * 128
    got = _refusal(
        lambda: kinesis.get_shard_iterator(
            StreamName=name, ShardId=at_limit, ShardIteratorType="TRIM_HORIZON"
        )
    )
    expected = (
        "ResourceNotFoundException",
        f"Could not find shard {at_limit} in stream {name} under account {ctx.account}.",
    )
    assert got == expected, f"128-character ShardId: expected {expected!r}, got {got!r}"

    iterator = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    records = _drain(kinesis, iterator)
    datas = [r["Data"] for r in records]
    assert datas == [payload], f"TRIM_HORIZON read returned {datas!r}, expected [{payload!r}]"
    assert records[0]["SequenceNumber"] == put["SequenceNumber"], (
        "the read record's sequence number differs from the one PutRecord returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
