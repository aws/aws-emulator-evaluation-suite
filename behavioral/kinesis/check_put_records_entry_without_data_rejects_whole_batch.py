"""put-records-entry-without-data-rejects-whole-batch."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-entry-without-data-rejects-whole-batch"
GROUP = "validation"
SERVICES = ["kinesis"]

# The third entry of the batch omits Data; the request is refused before any entry is stored.
_THIRD_ENTRY_NULL_DATA = (
    "ValidationException",
    "1 validation error detected: Value null at 'records.3.member.data' failed to satisfy "
    "constraint: Member must not be null",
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


def _batch_put(kin, arn: str, entries: list) -> dict:
    """PutRecords on a stream that just turned ACTIVE, retried while it is not yet routable."""
    for attempt in range(8):
        try:
            return kin.put_records(StreamARN=arn, Records=entries)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2.0, 0.25 * 2**attempt))
    raise AssertionError("unreachable")


def _stored(kin, arn: str) -> set:
    """Every (PartitionKey, Data) pair on the stream's only shard, read from TRIM_HORIZON."""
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
    """PutRecords whose third entry has no Data fails ValidationException as a whole: none of its
    complete entries is stored, while the same batch with every Data present is stored entirely.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecords.html
    """
    kin = ctx.client("kinesis")
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-kbatch-")

    kin.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_or_raise(lambda: _drop_stream(kin, name), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    whole = [{"PartitionKey": f"whole-{i}", "Data": f"{name}-whole-{i}".encode()} for i in range(3)]
    ok = _batch_put(kin, arn, whole)
    assert ok["FailedRecordCount"] == 0 and len(ok["Records"]) == 3, (
        f"the complete batch was not stored entry by entry: {ok!r}"
    )

    broken = [{"PartitionKey": f"broken-{i}", "Data": f"{name}-broken-{i}".encode()} for i in range(2)]
    broken.append({"PartitionKey": "broken-2"})
    got = _refused(lambda: unchecked.put_records(StreamARN=arn, Records=broken))
    assert got == _THIRD_ENTRY_NULL_DATA, (
        f"PutRecords with a Data-less third entry gave {got!r}, expected {_THIRD_ENTRY_NULL_DATA!r}"
    )

    expected = {(e["PartitionKey"], e["Data"]) for e in whole}
    deadline = time.monotonic() + 60.0
    stored = _stored(kin, arn)
    while not expected <= stored and time.monotonic() < deadline:
        time.sleep(1.0)
        stored = _stored(kin, arn)
    assert stored == expected, (
        f"the shard holds {sorted(stored)!r}; expected only the complete batch {sorted(expected)!r} "
        f"and none of the refused batch's entries"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
