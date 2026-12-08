"""put-record-multibyte-partition-key-over-256-characters-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-multibyte-partition-key-over-256-characters-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

# Two bytes in UTF-8, one in Latin-1 and two in UTF-16: a key of these separates a limit counted
# in characters from one counted in bytes, and a hash of the UTF-8 bytes from other encodings.
_WIDE = "é"
_LAST = "abcdefghijklmnopqrstuvwxyz0123456789"


def _refusal(call):
    """Run ``call`` and hand back the error's code and message; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _remove_stream(kin, name):
    """Delete the stream and wait until DescribeStreamSummary no longer finds it."""
    try:
        kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _owner(shards, key_bytes):
    """The shard whose hash key range holds MD5(key_bytes) read as a 128-bit integer."""
    point = int(hashlib.md5(key_bytes).hexdigest(), 16)
    for shard in shards:
        rng = shard["HashKeyRange"]
        if int(rng["StartingHashKey"]) <= point <= int(rng["EndingHashKey"]):
            return shard["ShardId"]
    raise AssertionError(f"no shard covers hash {point}; ranges were {shards!r}")


def _shards_of(kin, name):
    """ListShards of the stream, polled until the new stream is visible to it."""
    for attempt in range(10):
        try:
            return kin.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(min(2 ** attempt, 2))
    raise AssertionError(f"ListShards never found the ACTIVE stream {name!r}")


def _pick_key(shards):
    """A 256-character key whose UTF-8 hash lands on a different shard than its other encodings."""
    for last in _LAST:
        key = _WIDE * 255 + last
        home = _owner(shards, key.encode("utf-8"))
        if home != _owner(shards, key.encode("latin-1")) and home != _owner(
            shards, key.encode("utf-16-le")
        ):
            return key, home
    raise AssertionError("no candidate key separates the UTF-8 hash from the other encodings")


def _drain(kin, name, shard_id, ctx):
    """Every record on the shard from TRIM_HORIZON up to the tip."""
    iterator = kin.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    records = []
    for _ in range(40):
        left = ctx.time_left()
        if left is not None and left < 20:
            break
        page = kin.get_records(ShardIterator=iterator, Limit=100)
        records.extend(page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            return records
        iterator = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"shard {shard_id} was not read to its tip; {len(records)} record(s) seen")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutRecord counts a PartitionKey's 256-character limit in characters, not UTF-8 bytes: a
    256-character key of two-byte characters lands on the shard owning MD5 of its UTF-8 bytes,
    and a 257-character key is refused and stored on no shard.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecord.html
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-mbkey-")

    kin.create_stream(
        StreamName=name, ShardCount=2,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _remove_stream(kin, n))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    shards = _shards_of(kin, name)
    assert len(shards) == 2, f"a two-shard stream listed {[s['ShardId'] for s in shards]!r}"

    at_limit, home = _pick_key(shards)
    assert len(at_limit) == 256 and len(at_limit.encode("utf-8")) == 511, (
        f"the key holds {len(at_limit)} characters in {len(at_limit.encode('utf-8'))} bytes"
    )
    put = kin.put_record(StreamName=name, PartitionKey=at_limit, Data=b"key-at-limit")
    assert put["ShardId"] == home, (
        f"a 256-character key was placed on {put['ShardId']!r}; MD5 of its UTF-8 bytes is owned "
        f"by {home!r}"
    )

    over = _WIDE * 257
    got = _refusal(lambda: kin.put_record(StreamName=name, PartitionKey=over, Data=b"key-over"))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'partitionKey' failed to satisfy "
        "constraint: Member must have length less than or equal to 256",
    ), f"a 257-character key answered {got!r}"

    stored = {s["ShardId"]: _drain(kin, name, s["ShardId"], ctx) for s in shards}
    held = {sid: [(r["PartitionKey"], r["Data"]) for r in recs] for sid, recs in stored.items()}
    want = {s["ShardId"]: [] for s in shards}
    want[home] = [(at_limit, b"key-at-limit")]
    assert held == want, (
        f"shards hold {[(sid, len(v)) for sid, v in held.items()]!r}; expected only the "
        f"256-character key's record, on {home!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
