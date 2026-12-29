"""put-record-ordering-hint-on-auto-distribution-stream-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-record-ordering-hint-on-auto-distribution-stream-rejected'
GROUP = 'record-distribution'
SERVICES = ['kinesis']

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


def _summary_when(ctx, kin, arn: str, strategy: str) -> dict:
    """The stream summary once it is ACTIVE with ``strategy`` in effect."""
    stop = _deadline(ctx, 300.0)
    while True:
        summary = kin.describe_stream_summary(StreamARN=arn)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE" and summary.get("RecordDistributionStrategy") == strategy:
            return summary
        if time.monotonic() > stop:
            raise AssertionError(
                f"stream never reached ACTIVE with {strategy}: status {summary['StreamStatus']!r}, "
                f"strategy {summary.get('RecordDistributionStrategy')!r}"
            )
        time.sleep(2)


def _put_after_strategy_change(put) -> dict:
    """``put()`` once the writers see the new strategy; until then they keep the AUTO refusal."""
    for attempt in range(10):
        try:
            return put()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != (
                "InvalidArgumentException", _AUTO_HINT_REFUSAL
            ) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16.0))
    raise AssertionError("unreachable")


def _list_shards(kin, arn: str, token):
    """One ListShards page; a stream just reported ACTIVE can still list as CREATING briefly."""
    for attempt in range(10):
        try:
            return kin.list_shards(NextToken=token) if token else kin.list_shards(StreamARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt * 0.5, 4.0))
    raise AssertionError("unreachable")


def _payloads(ctx, kin, arn: str) -> set[bytes]:
    """Every record payload in the stream, each open shard read from TRIM_HORIZON to its tip."""
    shards = []
    token = None
    while True:
        page = _list_shards(kin, arn, token)
        shards.extend(s["ShardId"] for s in page["Shards"])
        token = page.get("NextToken")
        if not token:
            break
    seen: set[bytes] = set()
    for shard_id in shards:
        it = kin.get_shard_iterator(
            StreamARN=arn, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
        )["ShardIterator"]
        stop = _deadline(ctx, 60.0)
        while it:
            page = kin.get_records(StreamARN=arn, ShardIterator=it, Limit=1000)
            seen.update(r["Data"] for r in page["Records"])
            if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
                break
            if time.monotonic() > stop:
                raise AssertionError(f"shard {shard_id} never reached its tip")
            it = page.get("NextShardIterator")
            time.sleep(0.3)
    return seen


def _until_payloads_hold(ctx, kin, arn: str, wanted: set[bytes]) -> set[bytes]:
    stop = _deadline(ctx, 90.0)
    while True:
        seen = _payloads(ctx, kin, arn)
        if wanted <= seen:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"payloads {sorted(wanted - seen)!r} never became readable")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A stream with AUTO record distribution refuses a PutRecord carrying SequenceNumberForOrdering
    with InvalidArgumentException and stores nothing; the same put without the hint lands, and once
    the stream is back on USER_PARTITION_KEY the identical put with the hint is accepted.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/service-managed-pk-producing-errors.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/service-managed-pk-producing-behavior.html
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
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}", arn
    ), "the stream summary returned an ARN not naming this stream in this account and Region"
    _summary_when(ctx, kin, arn, "AUTO")

    control = kin.put_record(StreamARN=arn, Data=b"auto-control", PartitionKey="orders")
    first_seq = control["SequenceNumber"]
    assert first_seq.isdigit(), f"the control put returned sequence number {first_seq!r}"
    assert _SHARD_ID.fullmatch(control["ShardId"]), f"the control put named {control['ShardId']!r}"

    hinted = b"auto-hinted"
    got = _refusal(lambda: kin.put_record(
        StreamARN=arn, Data=hinted, PartitionKey="orders", SequenceNumberForOrdering=first_seq
    ))
    assert got == ("InvalidArgumentException", _AUTO_HINT_REFUSAL), (
        f"a hinted put on an AUTO stream answered {got!r}"
    )

    plain = b"auto-plain"
    kin.put_record(StreamARN=arn, Data=plain, PartitionKey="orders")
    seen = _until_payloads_hold(ctx, kin, arn, {b"auto-control", plain})
    assert hinted not in seen, f"the refused put was stored anyway; stream holds {sorted(seen)!r}"

    kin.update_stream_record_distribution_strategy(
        StreamARN=arn, RecordDistributionStrategy="USER_PARTITION_KEY"
    )
    _summary_when(ctx, kin, arn, "USER_PARTITION_KEY")
    accepted = _put_after_strategy_change(
        lambda: kin.put_record(
            StreamARN=arn, Data=hinted, PartitionKey="orders", SequenceNumberForOrdering=first_seq
        )
    )
    assert accepted["SequenceNumber"].isdigit(), (
        f"the accepted hinted put returned sequence number {accepted['SequenceNumber']!r}"
    )
    assert _SHARD_ID.fullmatch(accepted["ShardId"]), f"the hinted put named {accepted['ShardId']!r}"
    # The hint came from a record AUTO placed on any shard; ordering is compared within one key.
    chained = kin.put_record(
        StreamARN=arn, Data=b"auto-chained", PartitionKey="orders",
        SequenceNumberForOrdering=accepted["SequenceNumber"],
    )
    assert chained["SequenceNumber"].isdigit(), (
        f"the chained put returned sequence number {chained['SequenceNumber']!r}"
    )
    assert chained["ShardId"] == accepted["ShardId"], (
        f"one partition key landed on {accepted['ShardId']!r} and then {chained['ShardId']!r}"
    )
    assert int(chained["SequenceNumber"]) > int(accepted["SequenceNumber"]), (
        f"the chained put returned {chained['SequenceNumber']!r}, not above its hint "
        f"{accepted['SequenceNumber']!r}"
    )
    seen = _until_payloads_hold(ctx, kin, arn, {hinted, b"auto-chained"})
    assert {b"auto-control", plain, hinted, b"auto-chained"} <= seen, f"stream holds {sorted(seen)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
