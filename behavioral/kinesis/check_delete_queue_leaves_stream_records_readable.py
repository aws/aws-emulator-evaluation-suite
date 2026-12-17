"""delete-queue-leaves-stream-records-readable."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-queue-leaves-stream-records-readable"
GROUP = "queues"
SERVICES = ["kinesis"]

_PAYLOAD = b'{"order": 4417, "item": "lamp"}'
_KEY = "order-4417"
_STREAM_ARN = re.compile(r"^arn:aws[a-z-]*:kinesis:([a-z0-9-]+):(\d{12}):stream/(\S+)$")
_QUEUE_ARN = re.compile(r"^arn:aws[a-z-]*:kinesis:([a-z0-9-]+):(\d{12}):queue/[0-9a-z]+$")


def _window(ctx, cap_s: float) -> float:
    """Seconds a wait may take: at most cap_s, never past the check's own budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(20.0, min(cap_s, left - 60.0))


def _until(ctx, probe, what: str, cap_s: float = 240.0):
    """Poll probe() until it returns something truthy; raise naming what never happened."""
    deadline = time.monotonic() + _window(ctx, cap_s)
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _queue_gone(kin, arn: str) -> bool:
    try:
        kin.describe_queue(QueueARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_queue(ctx, kin, arn: str) -> None:
    """Delete the queue and wait until it no longer describes, so the stream can go after it."""
    try:
        kin.delete_queue(QueueARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(ctx, lambda: _queue_gone(kin, arn), "the queue to finish deleting", cap_s=180.0)


def _remove_stream(kin, name: str) -> None:
    try:
        kin.delete_stream(StreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _summary_when(kin, arn_or_name: dict, key: str, want):
    """The stream summary once its ``key`` equals ``want``, else None."""
    s = kin.describe_stream_summary(**arn_or_name)["StreamDescriptionSummary"]
    return s if s[key] == want else None


def _status(kin, arn: str) -> str:
    return kin.describe_queue(QueueARN=arn)["QueueDescription"]["QueueStatus"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue delivers a record already in its stream from TRIM_HORIZON; deleting the queue
    removes only the queue, and the stream still serves that record to a shard reader.
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-behav-kq-keep-")

    kin.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=stream: _remove_stream(kin, n))
    summary = _until(ctx, lambda: _summary_when(kin, {"StreamName": stream}, "StreamStatus", "ACTIVE"),
                     "the stream to become ACTIVE")
    stream_arn = summary["StreamARN"]
    match = _STREAM_ARN.match(stream_arn)
    assert match and match.groups() == (ctx.region, ctx.account, stream), (
        f"DescribeStreamSummary returned a stream ARN of unexpected shape: {stream_arn!r}")

    put = kin.put_record(StreamARN=stream_arn, Data=_PAYLOAD, PartitionKey=_KEY)

    queue = ctx.unique_name("sim2real-behav-kq-keep-q-")
    created = kin.create_queue(
        QueueName=queue,
        StreamConfigurationList=[{"StreamARN": stream_arn,
                                  "StartingPosition": {"Type": "TRIM_HORIZON"}}],
        Tags={"sim2real": CHECK},
    )["QueueDescription"]
    queue_arn = created["QueueARN"]
    ctx.on_cleanup(lambda a=queue_arn: _remove_queue(ctx, kin, a))
    match = _QUEUE_ARN.match(queue_arn)
    assert match and match.groups() == (ctx.region, ctx.account), (
        f"CreateQueue returned a queue ARN of unexpected shape: {queue_arn!r}")
    _until(ctx, lambda: _status(kin, queue_arn) == "ACTIVE", "the queue to become ACTIVE")

    def _ours():
        got = kin.receive_queue_records(QueueARN=queue_arn, Limit=10, WaitTimeSeconds=10)
        return [r for r in got["QueueRecords"] if r["Data"] == _PAYLOAD]

    delivered = _until(ctx, _ours, "the queue to deliver the record written before it existed")
    assert len(delivered) == 1, f"the one record arrived {len(delivered)} times: {delivered!r}"
    record = delivered[0]
    assert record["PartitionKey"] == _KEY, f"partition key came back {record['PartitionKey']!r}"
    assert record["ReceiveCount"] == 1, f"first delivery carried ReceiveCount {record['ReceiveCount']!r}"

    kin.delete_queue(QueueARN=queue_arn)
    _until(ctx, lambda: _queue_gone(kin, queue_arn), "the deleted queue to stop describing")
    code, message = _refusal(lambda: kin.describe_queue(QueueARN=queue_arn))
    assert code == "ResourceNotFoundException", f"a deleted queue described as {code!r}"
    assert message.startswith("Queue ") and message.endswith(" not found."), (
        f"a deleted queue's refusal said {message!r}")

    remaining = _until(ctx, lambda: _summary_when(kin, {"StreamARN": stream_arn}, "QueueCount", 0),
                       "the stream to report no queues")
    assert remaining["StreamStatus"] == "ACTIVE", (
        f"deleting the queue left the stream {remaining['StreamStatus']!r}, expected ACTIVE")

    iterator = kin.get_shard_iterator(
        StreamARN=stream_arn, ShardId=put["ShardId"],
        ShardIteratorType="AT_SEQUENCE_NUMBER", StartingSequenceNumber=put["SequenceNumber"],
    )["ShardIterator"]
    records = _until(
        ctx,
        lambda: kin.get_records(StreamARN=stream_arn, ShardIterator=iterator, Limit=1)["Records"],
        "the stream to serve the record at its sequence number",
    )
    assert records[0]["SequenceNumber"] == put["SequenceNumber"], (
        f"the shard read started at {records[0]['SequenceNumber']!r}, not the written record")
    assert records[0]["Data"] == _PAYLOAD, (
        f"after the queue was deleted the stream returned {records[0]['Data']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
