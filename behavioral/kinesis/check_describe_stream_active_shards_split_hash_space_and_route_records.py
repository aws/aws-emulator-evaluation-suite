"""describe-stream-active-shards-split-hash-space-and-route-records."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-stream-active-shards-split-hash-space-and-route-records"
GROUP = "stream-lifecycle"
SERVICES = ["kinesis"]

_HASH_MAX = 2**128 - 1
_SHARDS = 2


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else min(default, max(left - 30.0, 5.0))


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _describe_until_active(kinesis, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = kinesis.describe_stream(StreamName=name)["StreamDescription"]
        if desc["StreamStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {desc['StreamStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stream(kinesis, name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _key_hashing(where) -> str:
    """The first partition key whose MD5 hash key satisfies ``where``."""
    for i in range(1000):
        key = f"pk-{i}"
        if where(int(hashlib.md5(key.encode()).hexdigest(), 16)):
            return key
    raise AssertionError("no candidate partition key hashes into the wanted range")


def _put_once_writable(kinesis, budget_s: float, **record) -> dict:
    """PutRecord, retried while the ACTIVE stream's write path still answers not-found."""
    deadline = time.monotonic() + budget_s
    for _ in range(20):
        try:
            return kinesis.put_record(**record)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)
    raise AssertionError("the ACTIVE stream refused writes as not found on every attempt")


def _read_shard(kinesis, name: str, shard_id: str, budget_s: float) -> list[bytes]:
    """Every record on the shard from TRIM_HORIZON, following the iterator to the tip."""
    it = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    deadline = time.monotonic() + budget_s
    seen: list[bytes] = []
    while True:
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        seen.extend(r["Data"] for r in page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"shard read did not reach the tip in {budget_s:.0f}s")
        it = page["NextShardIterator"]
        time.sleep(0.5)


@tags("axis:happy-path", "cap:c4", "cap:c2", "concern:representation", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DescribeStream moves a new stream to ACTIVE with open shards that partition the whole hash
    key space, PutRecord routes by ExplicitHashKey over the partition key's hash to the shard owning
    it, and the deleted stream then answers ResourceNotFoundException.
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-ds-life-")

    kinesis.create_stream(
        StreamName=name, ShardCount=_SHARDS, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_stream(kinesis, name))

    first = kinesis.describe_stream(StreamName=name)["StreamDescription"]
    assert first["StreamStatus"] in ("CREATING", "ACTIVE"), (
        f"a just-created stream described as {first['StreamStatus']!r}"
    )
    arn_re = rf"arn:aws[a-z-]*:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}"
    assert re.fullmatch(arn_re, first["StreamARN"]), (
        f"StreamARN at creation has the wrong shape: {first['StreamARN']!r}"
    )

    desc = _describe_until_active(kinesis, name, _left(ctx, 180.0))
    assert (desc["StreamName"], desc["StreamARN"]) == (name, first["StreamARN"]), (
        f"the ACTIVE stream is named {desc['StreamName']!r} with a changed ARN"
    )
    assert (desc["RetentionPeriodHours"], desc["EncryptionType"], desc["HasMoreShards"],
            desc["StreamModeDetails"]["StreamMode"]) == (24, "NONE", False, "PROVISIONED"), (
        f"ACTIVE stream reports retention={desc['RetentionPeriodHours']!r} "
        f"encryption={desc['EncryptionType']!r} more={desc['HasMoreShards']!r} "
        f"mode={desc['StreamModeDetails']!r}"
    )

    shards = desc["Shards"]
    assert len(shards) == _SHARDS, f"expected {_SHARDS} shards, DescribeStream listed {len(shards)}"
    ranges = sorted(
        (int(s["HashKeyRange"]["StartingHashKey"]), int(s["HashKeyRange"]["EndingHashKey"]),
         s["ShardId"]) for s in shards
    )
    assert ranges[0][0] == 0 and ranges[-1][1] == _HASH_MAX, (
        f"shards cover [{ranges[0][0]}, {ranges[-1][1]}], not the whole 128-bit hash space"
    )
    for (lo_a, hi_a, _), (lo_b, _, _) in zip(ranges, ranges[1:]):
        assert lo_b == hi_a + 1 and lo_a <= hi_a, (
            f"adjacent shard ranges do not abut: one ends at {hi_a}, the next starts at {lo_b}"
        )
    for s in shards:
        assert re.fullmatch(r"shardId-\d{12}", s["ShardId"]), f"shard id shape: {s['ShardId']!r}"
        seq = s["SequenceNumberRange"]
        assert "EndingSequenceNumber" not in seq and seq["StartingSequenceNumber"].isdigit(), (
            f"an open shard of a new stream reports sequence range {seq!r}"
        )
        assert "ParentShardId" not in s, f"a shard of a new stream has a parent: {s!r}"

    # Each record's partition key hashes to the other shard, so only ExplicitHashKey can route it.
    upper_lo, _, upper_id = ranges[-1]
    lower_id = ranges[0][2]
    to_upper = (f"up-{name}".encode(), _key_hashing(lambda h: h < upper_lo), str(upper_lo))
    to_lower = (f"down-{name}".encode(), _key_hashing(lambda h: h >= upper_lo), "0")
    for (payload, pkey, ehk), want in ((to_upper, upper_id), (to_lower, lower_id)):
        put = _put_once_writable(kinesis, _left(ctx, 60.0), StreamName=name, Data=payload,
                                 PartitionKey=pkey, ExplicitHashKey=ehk)
        assert put["ShardId"] == want, (
            f"explicit hash key {ehk} went to {put['ShardId']!r}, not the shard owning it {want!r}"
        )
    got_upper = _read_shard(kinesis, name, upper_id, _left(ctx, 60.0))
    got_lower = _read_shard(kinesis, name, lower_id, _left(ctx, 60.0))
    assert (got_upper, got_lower) == ([to_upper[0]], [to_lower[0]]), (
        f"upper shard held {len(got_upper)} record(s), lower {len(got_lower)}; expected the "
        "record routed to each"
    )

    kinesis.delete_stream(StreamName=name)
    deadline = time.monotonic() + _left(ctx, 180.0)
    while True:
        try:
            status = kinesis.describe_stream(StreamName=name)["StreamDescription"]["StreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted stream still described as {status!r} when the wait ran out")
        time.sleep(2)
    got = _error(lambda: kinesis.describe_stream(StreamName=name))
    assert got == ("ResourceNotFoundException",
                   f"Stream {name} under account {ctx.account} not found."), (
        f"describing the deleted stream answered {got!r}"
    )
    got = _error(lambda: kinesis.put_record(StreamName=name, Data=b"x", PartitionKey="pk"))
    assert got == ("ResourceNotFoundException",
                   f"Stream {name} under account {ctx.account} not found."), (
        f"writing to the deleted stream answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
