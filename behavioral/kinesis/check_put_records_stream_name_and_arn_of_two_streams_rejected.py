"""put-records-stream-name-and-arn-of-two-streams-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-stream-name-and-arn-of-two-streams-rejected"
GROUP = "data-plane"
SERVICES = ["kinesis"]

SHARD = "shardId-000000000000"


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but it answered {answer!r}")


def _templated(message, values):
    """``message`` with each run-made value replaced by its ``<label>``, so fixed wording compares exactly."""
    for label, value in values:
        message = message.replace(value, f"<{label}>")
    return message


def _gone(kin, ctx, name):
    """Delete the stream if present and poll until DescribeStreamSummary no longer finds it."""
    try:
        kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 180.0) - 30))
    while time.monotonic() < deadline:
        try:
            kin.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name} was still listed after its delete")


def _active_arn(kin, ctx, name):
    """Poll until the stream is ACTIVE and return its ARN."""
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 180.0) - 60))
    summary = None
    while time.monotonic() < deadline:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        time.sleep(2)
    raise AssertionError(f"stream {name} stayed {summary and summary['StreamStatus']!r}")


def _served(kin, ctx, name):
    """Poll until the stream's shard hands out an iterator; a newly ACTIVE shard may read as not found."""
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 90.0) - 60))
    for attempt in range(10):
        try:
            kin.get_shard_iterator(StreamName=name, ShardId=SHARD, ShardIteratorType="LATEST")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"stream {name} kept reading its shard as not found while ACTIVE")


def _shard_until(kin, ctx, name, want):
    """Poll a TRIM_HORIZON read of the stream's one shard until its data equals ``want``."""
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 90.0) - 60))
    data = None
    while time.monotonic() < deadline:
        it = kin.get_shard_iterator(StreamName=name, ShardId=SHARD, ShardIteratorType="TRIM_HORIZON")
        it, data = it["ShardIterator"], []
        while it:
            page = kin.get_records(ShardIterator=it, Limit=100)
            data.extend(r["Data"] for r in page["Records"])
            it = page.get("NextShardIterator")
            if not page["Records"] and page.get("MillisBehindLatest") == 0:
                break
        if data == want:
            return
        time.sleep(2)
    raise AssertionError(f"stream {name} holds {data!r}, expected {want!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecords naming one stream by StreamName and another by StreamARN is refused whole, and neither
    stream stores any of its entries; a name and ARN of the same stream write every entry there.
    """
    kin = ctx.client("kinesis")
    named = ctx.unique_name("sim2real-prnm-")
    other = ctx.unique_name("sim2real-prar-")
    for stream in (named, other):
        kin.create_stream(
            StreamName=stream, ShardCount=1,
            StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda s=stream: _gone(kin, ctx, s))
    named_arn = _active_arn(kin, ctx, named)
    other_arn = _active_arn(kin, ctx, other)
    for stream in (named, other):
        _served(kin, ctx, stream)

    batch = [{"Data": f"crossed-{i}".encode(), "PartitionKey": f"p{i}"} for i in range(3)]
    code, message = _refused(lambda: kin.put_records(StreamName=named, StreamARN=other_arn, Records=batch))
    got = (code, _templated(message, [("StreamName", named), ("ARN stream name", other)]))
    want = (
        "InvalidArgumentException",
        "Input stream name <StreamName> doesn't match the inferred name in stream arn <ARN stream name>",
    )
    assert got == want, f"the PutRecords naming two streams answered {got!r}, expected {want!r}"

    control = [{"Data": f"matched-{i}".encode(), "PartitionKey": f"p{i}"} for i in range(3)]
    put = kin.put_records(StreamName=named, StreamARN=named_arn, Records=control)
    assert put["FailedRecordCount"] == 0, f"the matched PutRecords failed entries: {put['Records']!r}"
    marker = b"after-the-refusal"
    kin.put_records(StreamARN=other_arn, Records=[{"Data": marker, "PartitionKey": "m"}])

    # One shard orders records by arrival, so an entry stored by the refused call would precede these.
    _shard_until(kin, ctx, named, [r["Data"] for r in control])
    _shard_until(kin, ctx, other, [marker])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
