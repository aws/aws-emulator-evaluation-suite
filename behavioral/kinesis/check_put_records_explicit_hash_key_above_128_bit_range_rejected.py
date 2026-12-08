"""put-records-explicit-hash-key-above-128-bit-range-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-explicit-hash-key-above-128-bit-range-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

# Both are 39 decimal digits, inside the member's pattern; only the second exceeds the key space.
_TOP = str(2 ** 128 - 1)
_PAST_TOP = str(2 ** 128)


def _refusal(call):
    """Run ``call`` and hand back the error's code and message; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the batch was expected to be refused but returned {answer!r}")


def _remove_stream(kin, name):
    """Delete the stream and wait until it is gone."""
    try:
        kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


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


def _payloads(kin, name, shard_id, ctx):
    """The Data of every record on the shard from TRIM_HORIZON up to the tip, in order."""
    iterator = kin.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen = []
    for _ in range(40):
        left = ctx.time_left()
        if left is not None and left < 20:
            break
        page = kin.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(r["Data"] for r in page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            return seen
        iterator = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"shard {shard_id} was not read to its tip; it held {seen!r} so far")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutRecords refuses a whole batch when one entry's ExplicitHashKey is 2^128, one past the
    key space, and stores none of it; with 2^128-1 instead, that entry lands on the top shard.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecordsRequestEntry.html
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-ehk128-")

    kin.create_stream(
        StreamName=name, ShardCount=2,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _remove_stream(kin, n))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    shards = sorted(_shards_of(kin, name), key=lambda s: int(s["HashKeyRange"]["StartingHashKey"]))
    assert len(shards) == 2, f"a two-shard stream listed {[s['ShardId'] for s in shards]!r}"
    low, high = shards[0]["ShardId"], shards[1]["ShardId"]
    assert shards[1]["HashKeyRange"]["EndingHashKey"] == _TOP, (
        f"the top shard ends at {shards[1]['HashKeyRange']['EndingHashKey']!r}, expected {_TOP}"
    )

    got = _refusal(lambda: kin.put_records(StreamName=name, Records=[
        {"Data": b"refused-low", "PartitionKey": "pk", "ExplicitHashKey": "0"},
        {"Data": b"refused-high", "PartitionKey": "pk", "ExplicitHashKey": _PAST_TOP},
    ]))
    assert got == (
        "InvalidArgumentException",
        "Invalid ExplicitHashKey. ExplicitHashKey must be in the range: [0, 2^128-1]. "
        f"Specified value was {_PAST_TOP}",
    ), f"an ExplicitHashKey of 2^128 in a batch answered {got!r}"

    kept = kin.put_records(StreamName=name, Records=[
        {"Data": b"kept-low", "PartitionKey": "pk", "ExplicitHashKey": "0"},
        {"Data": b"kept-high", "PartitionKey": "pk", "ExplicitHashKey": _TOP},
    ])
    assert kept["FailedRecordCount"] == 0, f"the in-range batch reported {kept!r}"
    placed = [r["ShardId"] for r in kept["Records"]]
    assert placed == [low, high], f"the in-range batch landed on {placed!r}, expected {[low, high]!r}"

    held = {low: _payloads(kin, name, low, ctx), high: _payloads(kin, name, high, ctx)}
    assert held == {low: [b"kept-low"], high: [b"kept-high"]}, (
        f"the shards hold {held!r}; only the in-range batch should be stored"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
