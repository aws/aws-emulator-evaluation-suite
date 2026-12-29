"""out-of-range-explicit-hash-key-ignored-on-auto-then-rejected-on-user-keys."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'out-of-range-explicit-hash-key-ignored-on-auto-then-rejected-on-user-keys'
GROUP = 'record-distribution'
SERVICES = ['kinesis']

_PAST_HASH_SPACE = str(2 ** 128)  # one above the largest hash key any shard can own
_LOWEST_HASH = "0"
_SPREAD_PUTS = 24  # all on one of an on-demand stream's shards is under one in a million
_SHARD_ID = re.compile(r"shardId-\d{12}")
_AUTO_HINT_REFUSAL = (
    "SequenceNumberForOrdering is not supported for streams using the AUTO record distribution "
    "strategy, where records are not ordered by partition key."
)


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the put to be refused, but it was accepted: {result!r}")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 60.0))
    return time.monotonic() + budget


def _settled(ctx, kin, name: str, strategy: str) -> dict:
    """The summary once the stream is ACTIVE under ``strategy``."""
    stop = _deadline(ctx, 300.0)
    while True:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE" and summary.get("RecordDistributionStrategy") == strategy:
            return summary
        if time.monotonic() > stop:
            raise AssertionError(
                f"stream stuck at {summary['StreamStatus']!r} under "
                f"{summary.get('RecordDistributionStrategy')!r}, waiting for {strategy}"
            )
        time.sleep(2)


def _shards(kin, arn: str) -> list[dict]:
    """Every shard of the stream; a freshly ACTIVE stream may list as CREATING for a moment."""
    found: list[dict] = []
    token = None
    while True:
        for attempt in range(10):
            try:
                page = kin.list_shards(NextToken=token) if token else kin.list_shards(StreamARN=arn)
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 9:
                    raise
                time.sleep(min(0.5 * 2 ** attempt, 4.0))
        found.extend(page["Shards"])
        token = page.get("NextToken")
        if not token:
            return found


def _on_shard(ctx, kin, arn: str, shard_id: str) -> set[bytes]:
    it = kin.get_shard_iterator(
        StreamARN=arn, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    got: set[bytes] = set()
    stop = _deadline(ctx, 60.0)
    while it:
        page = kin.get_records(StreamARN=arn, ShardIterator=it, Limit=1000)
        got.update(r["Data"] for r in page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"shard {shard_id} was not read to its tip")
        it = page.get("NextShardIterator")
        time.sleep(0.3)
    return got


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Under AUTO distribution a PutRecord ExplicitHashKey is ignored: one past the hash space is
    stored and a pinned key spreads over shards. Under USER_PARTITION_KEY the same out-of-range key
    is refused with InvalidArgumentException and stored nowhere, while the lowest key pins its shard.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/service-managed-pk-producing-behavior.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/service-managed-pk-producing-errors.html
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name()
    kin.create_stream(
        StreamName=name,
        StreamModeDetails={"StreamMode": "ON_DEMAND"},
        RecordDistributionStrategy="AUTO",
    )
    ctx.on_cleanup(_teardown(
        lambda n=name: kin.delete_stream(StreamName=n, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    arn = _settled(ctx, kin, name, "AUTO")["StreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}", arn
    ), "the stream summary returned an ARN not naming this stream in this account and Region"
    shards = _shards(kin, arn)
    assert len(shards) >= 2, f"the on-demand stream opened {len(shards)} shard(s)"
    low_shard = next(
        s["ShardId"] for s in shards if int(s["HashKeyRange"]["StartingHashKey"]) == 0
    )

    ignored = kin.put_record(
        StreamARN=arn, Data=b"auto-out-of-range", PartitionKey="pinned",
        ExplicitHashKey=_PAST_HASH_SPACE,
    )
    assert _SHARD_ID.fullmatch(ignored["ShardId"]), f"the put named shard {ignored['ShardId']!r}"
    assert ignored["SequenceNumber"].isdigit(), (
        f"the put returned sequence number {ignored['SequenceNumber']!r}"
    )
    # Stop at the second shard seen: AUTO places each record at random, whatever the hash key.
    pinned_shards: set[str] = set()
    for i in range(_SPREAD_PUTS):
        pinned_shards.add(kin.put_record(
            StreamARN=arn, Data=f"auto-low-{i}".encode(), PartitionKey="pinned",
            ExplicitHashKey=_LOWEST_HASH,
        )["ShardId"])
        if len(pinned_shards) >= 2:
            break
    assert len(pinned_shards) >= 2, (
        f"{_SPREAD_PUTS} puts naming the lowest hash key all landed on {sorted(pinned_shards)!r}"
    )
    stop = _deadline(ctx, 60.0)
    while b"auto-out-of-range" not in _on_shard(ctx, kin, arn, ignored["ShardId"]):
        if time.monotonic() > stop:
            raise AssertionError(f"the accepted record is not on {ignored['ShardId']!r}")
        time.sleep(2)

    kin.update_stream_record_distribution_strategy(
        StreamARN=arn, RecordDistributionStrategy="USER_PARTITION_KEY"
    )
    _settled(ctx, kin, name, "USER_PARTITION_KEY")
    # Writers refuse SequenceNumberForOrdering only under AUTO, so its acceptance shows the switch
    # has reached the data plane before the refusal below is graded.
    gate = ignored["SequenceNumber"]
    for attempt in range(10):
        try:
            kin.put_record(StreamARN=arn, Data=b"user-gate", PartitionKey="pinned",
                           SequenceNumberForOrdering=gate)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != (
                "InvalidArgumentException", _AUTO_HINT_REFUSAL
            ) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16.0))

    refused = b"user-out-of-range"
    got = _refusal(lambda: kin.put_record(
        StreamARN=arn, Data=refused, PartitionKey="pinned", ExplicitHashKey=_PAST_HASH_SPACE,
    ))
    assert got == (
        "InvalidArgumentException",
        "Invalid ExplicitHashKey. ExplicitHashKey must be in the range: "
        f"[0, 2^128-1]. Specified value was {_PAST_HASH_SPACE}",
    ), f"an out-of-range ExplicitHashKey under USER_PARTITION_KEY answered {got!r}"

    user_shards = {
        kin.put_record(
            StreamARN=arn, Data=f"user-low-{i}".encode(), PartitionKey="pinned",
            ExplicitHashKey=_LOWEST_HASH,
        )["ShardId"]
        for i in range(4)
    }
    assert user_shards == {low_shard}, (
        f"the lowest hash key landed on {sorted(user_shards)!r}, not on {low_shard!r}"
    )
    pinned = {f"user-low-{i}".encode() for i in range(4)}
    stop = _deadline(ctx, 60.0)
    while True:
        stored = set()
        for shard in shards:
            stored |= _on_shard(ctx, kin, arn, shard["ShardId"])
        if pinned <= stored:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"pinned records never read back: {sorted(pinned - stored)!r}")
        time.sleep(2)
    assert refused not in stored, "the refused out-of-range record was stored"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
