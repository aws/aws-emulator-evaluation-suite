"""put-records-over-500-entries-rejected-and-nothing-stored."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-over-500-entries-rejected-and-nothing-stored"
GROUP = "put-records-batch-size"
SERVICES = ["kinesis"]

_MAX_ENTRIES = 500


def _batch(tag: str, count: int) -> list[dict]:
    return [{"Data": f"{tag}-{i}".encode(), "PartitionKey": f"pk-{i % 7}"} for i in range(count)]


def _too_many_message(tag: str, count: int) -> str:
    """The refusal text, which renders every entry of the batch it refuses."""
    entries = ", ".join(
        f"PutRecordsRequestEntry(data=java.nio.HeapByteBuffer[pos=0 lim={n} cap={n}], "
        f"explicitHashKey=null, partitionKey={e['PartitionKey']})"
        for e in _batch(tag, count)
        for n in [len(e["Data"])]
    )
    return (
        f"1 validation error detected: Value '[{entries}]' at 'records' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_MAX_ENTRIES}"
    )


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the PutRecords call to be refused, but it returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_active(kinesis, name: str, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name} still {status!r} after {budget_s}s")
        time.sleep(2)


def _first_put(kinesis, name: str, records: list[dict], attempts: int = 8) -> dict:
    """PutRecords, retried while a just-ACTIVE stream is not yet found for writes."""
    for attempt in range(attempts):
        try:
            return kinesis.put_records(StreamName=name, Records=records)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(1.0 * (2**attempt), 8.0))
    raise AssertionError("unreachable")


def _read_all(kinesis, name: str, budget_s: float = 120.0) -> list[bytes]:
    """Every record on the stream's single shard, read from the trim horizon to the tip."""
    shard = kinesis.list_shards(StreamName=name)["Shards"][0]["ShardId"]
    it = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen: list[bytes] = []
    deadline = time.monotonic() + budget_s
    while it:
        page = kinesis.get_records(ShardIterator=it, Limit=10000)
        seen.extend(r["Data"] for r in page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"shard read did not reach the tip in {budget_s}s")
        it = page.get("NextShardIterator")
        time.sleep(0.25)
    return seen


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutRecords stores a full batch of 500 entries but refuses 501 entries, and an empty list,
    as a whole: no record of either refused batch is readable from the shard afterwards.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecords.html
    """
    kinesis = ctx.client("kinesis")
    unchecked = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-kin-batch-")

    kinesis.create_stream(StreamName=name, ShardCount=1)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    _wait_active(kinesis, name)

    full = _first_put(kinesis, name, _batch("full", _MAX_ENTRIES))
    assert full.get("FailedRecordCount", 0) == 0, (
        f"a {_MAX_ENTRIES}-entry batch had failed entries: {full.get('FailedRecordCount')!r}"
    )
    assert len(full["Records"]) == _MAX_ENTRIES, (
        f"a {_MAX_ENTRIES}-entry batch answered {len(full['Records'])} result entries"
    )

    over = _refusal(
        lambda: kinesis.put_records(StreamName=name, Records=_batch("over", _MAX_ENTRIES + 1))
    )
    assert over == ("ValidationException", _too_many_message("over", _MAX_ENTRIES + 1)), (
        f"a {_MAX_ENTRIES + 1}-entry batch was refused with {over[0]!r}: {over[1][-200:]!r}"
    )

    empty = _refusal(lambda: unchecked.put_records(StreamName=name, Records=[]))
    assert empty == (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'records' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    ), f"an empty batch was refused with {empty!r}"

    stored = _read_all(kinesis, name)
    expected = sorted(f"full-{i}".encode() for i in range(_MAX_ENTRIES))
    assert sorted(stored) == expected, (
        f"the shard holds {len(stored)} records; expected exactly the {_MAX_ENTRIES} accepted "
        f"ones, and refused entries present: {[d for d in stored if d.startswith(b'over-')][:5]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
