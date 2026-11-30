"""auto-distribution-refused-on-provisioned-stream-keeps-key-routing."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-distribution-refused-on-provisioned-stream-keeps-key-routing"
GROUP = "record-distribution"
SERVICES = ["kinesis"]

_CANDIDATE_KEYS = [f"route-key-{i:02d}" for i in range(32)]
_RECORDS_PER_KEY = 4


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


def _owner(shards, key):
    """The shard whose hash range holds the MD5 of ``key`` as a 128-bit integer."""
    point = int(hashlib.md5(key.encode("utf-8")).hexdigest(), 16)
    for shard in shards:
        rng = shard["HashKeyRange"]
        if int(rng["StartingHashKey"]) <= point <= int(rng["EndingHashKey"]):
            return shard["ShardId"]
    raise AssertionError(f"no shard covers hash {point} of key {key!r}")


def _read_shard(kinesis, name, shard_id, want):
    """Every record in the shard, read from TRIM_HORIZON until ``want`` arrived and it is caught up."""
    it = _settled(
        lambda: kinesis.get_shard_iterator(
            StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
        )
    )["ShardIterator"]
    seen = []
    deadline = time.monotonic() + 90
    while True:
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        seen.extend(page["Records"])
        it = page["NextShardIterator"]
        if len(seen) >= want and not page["Records"] and page["MillisBehindLatest"] == 0:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"shard {shard_id} yielded {len(seen)} record(s) of {want} within 90 s"
            )
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A provisioned stream refuses the AUTO record distribution strategy, reports no strategy
    afterwards, and keeps placing each record on the shard that owns its partition key's MD5 hash.
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kds-route-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=2,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    arn = summary["StreamARN"]
    assert summary["StreamModeDetails"]["StreamMode"] == "PROVISIONED", (
        f"stream mode is {summary['StreamModeDetails']!r}, expected PROVISIONED"
    )

    got = _refusal(
        lambda: kinesis.update_stream_record_distribution_strategy(
            StreamARN=arn, RecordDistributionStrategy="AUTO"
        )
    )
    want = (
        "ValidationException",
        f"Request is invalid. Stream {name} under account {ctx.account} is in Provisioned mode.",
    )
    assert got == want, f"setting AUTO on the provisioned stream answered {got!r}, expected {want!r}"

    after = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert "RecordDistributionStrategy" not in after, (
        "after the refused update the stream reports RecordDistributionStrategy "
        f"{after.get('RecordDistributionStrategy')!r}, expected the member to be absent"
    )

    shards = _settled(lambda: kinesis.list_shards(StreamName=name))["Shards"]
    assert len(shards) == 2, f"ListShards returned {len(shards)} shard(s), expected 2"
    by_shard = {}
    for key in _CANDIDATE_KEYS:
        by_shard.setdefault(_owner(shards, key), key)
    assert len(by_shard) == 2, f"candidate keys hash into only {sorted(by_shard)!r}"

    expected = {}
    for shard_id, key in sorted(by_shard.items()):
        for n in range(_RECORDS_PER_KEY):
            payload = f"{key}|{n}".encode()
            put = _settled(
                lambda k=key, d=payload: kinesis.put_record(StreamName=name, PartitionKey=k, Data=d)
            )
            assert put["ShardId"] == shard_id, (
                f"record {n} with key {key!r} went to {put['ShardId']!r}, expected the "
                f"MD5 owner {shard_id!r}"
            )
            expected.setdefault(shard_id, []).append(payload)

    for shard_id, payloads in sorted(expected.items()):
        records = _read_shard(kinesis, name, shard_id, len(payloads))
        data = [r["Data"] for r in records]
        assert data == payloads, (
            f"shard {shard_id} holds {data!r}, expected exactly its key's records in write "
            f"order {payloads!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
