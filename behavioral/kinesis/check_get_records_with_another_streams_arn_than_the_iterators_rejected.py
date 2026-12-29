"""get-records-with-another-streams-arn-than-the-iterators-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-records-with-another-streams-arn-than-the-iterators-rejected"
GROUP = "data-plane"
SERVICES = ["kinesis"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stream(kin, name: str) -> None:
    """Delete the stream, backing off while it is still CREATING; at most 5 tries."""
    delay = 1.0
    for attempt in range(5):
        try:
            kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 4:
                raise
            time.sleep(delay)
            delay *= 2


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stream(ctx, kin, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    kin.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=name: _delete_stream(kin, n), "ResourceNotFoundException"))
    return name


def _stream_arn(ctx, kin, name: str) -> str:
    """The stream's ARN from DescribeStreamSummary, checked against its account, Region and name."""
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    pattern = rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}"
    assert re.fullmatch(pattern, arn), f"stream {name!r} reports ARN {arn!r}"
    return arn


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetRecords naming a StreamARN other than the stream its shard iterator was issued for is
    refused and returns nothing; the same iterator with its own stream's ARN returns the record.
    """
    kin = ctx.client("kinesis")
    source = _stream(ctx, kin, "sim2real-iterown-")
    other = _stream(ctx, kin, "sim2real-iterother-")
    for n in (source, other):
        kin.get_waiter("stream_exists").wait(
            StreamName=n, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )
    source_arn = _stream_arn(ctx, kin, source)
    other_arn = _stream_arn(ctx, kin, other)

    data = b"record-read-through-its-own-stream"
    put = kin.put_record(StreamARN=source_arn, Data=data, PartitionKey="k")
    assert re.fullmatch(r"shardId-\d{12}", put["ShardId"]), f"PutRecord ShardId {put['ShardId']!r}"
    assert re.fullmatch(r"[1-9]\d{0,128}", put["SequenceNumber"]), (
        f"PutRecord SequenceNumber {put['SequenceNumber']!r} is not a decimal sequence number"
    )
    it = kin.get_shard_iterator(
        StreamARN=source_arn, ShardId=put["ShardId"], ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=put["SequenceNumber"],
    )["ShardIterator"]

    got = _refusal(lambda: kin.get_records(ShardIterator=it, StreamARN=other_arn))
    want = (
        "InvalidArgumentException",
        f"Input stream name {source} doesn't match the inferred name in stream arn {other}",
    )
    assert got == want, f"GetRecords with another stream's ARN answered {got!r}, expected {want!r}"

    # The refused call consumed nothing: the same iterator, with its own ARN, reads the record.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(15.0, min(60.0, left - 90.0)))
    current = it
    while True:
        resp = kin.get_records(ShardIterator=current, StreamARN=source_arn, Limit=1)
        if resp["Records"]:
            break
        current = resp.get("NextShardIterator")
        assert current, "an iterator on an open shard returned no next iterator"
        assert time.monotonic() < deadline, "the record was not read back through its own stream"
        time.sleep(0.5)
    read = [(r["SequenceNumber"], r["Data"]) for r in resp["Records"]]
    assert read == [(put["SequenceNumber"], data)], (
        f"the iterator read through its own stream's ARN returned {read!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
