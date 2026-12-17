"""queue-redelivers-unacknowledged-record-after-visibility-timeout."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-redelivers-unacknowledged-record-after-visibility-timeout"
GROUP = "queue-delivery"
SERVICES = ["kinesis"]

_VISIBILITY_S = 5


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else min(default, max(left - 60.0, 5.0))


def _gone(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_queue(kinesis, arn: str, budget_s: float) -> None:
    """Delete the queue and wait until DescribeQueue no longer finds it."""
    try:
        kinesis.delete_queue(QueueARN=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kinesis.describe_queue(QueueARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"queue still present {budget_s:.0f}s after DeleteQueue")
        time.sleep(2)


def _until(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget_s:.0f}s; last read {got!r}")
        time.sleep(1)


def _put_once_writable(kinesis, budget_s: float, **request) -> dict:
    """PutRecords, retried while the ACTIVE stream's write path still answers not-found."""
    deadline = time.monotonic() + budget_s
    for _ in range(20):
        try:
            return kinesis.put_records(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)
    raise AssertionError("the ACTIVE stream refused writes as not found on every attempt")


# timing:real-time — visibility: 5 s https://aws.amazon.com/blogs/big-data/reduce-the-complexity-and-cost-of-real-time-processing-with-queues-in-amazon-kinesis-data-streams/
@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A Kinesis queue hides a received record for its visibility timeout and then redelivers it with
    the same RecordId and a higher ReceiveCount, while an acknowledged record is never delivered again.
    """
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-kq-")
    kinesis.create_stream(StreamName=stream, StreamModeDetails={"StreamMode": "ON_DEMAND"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _gone(lambda: kinesis.delete_stream(StreamName=stream,
                                                              EnforceConsumerDeletion=True),
                                 "ResourceNotFoundException"))
    summary = _until(
        lambda: kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", _left(ctx, 120.0), "the stream becoming ACTIVE")

    queue_name = ctx.unique_name("sim2real-kq-")
    created = kinesis.create_queue(
        QueueName=queue_name,
        StreamConfigurationList=[{"StreamARN": summary["StreamARN"],
                                  "StartingPosition": {"Type": "TRIM_HORIZON"}}],
        QueueAttributes={"VisibilityTimeoutSeconds": _VISIBILITY_S,
                         "DeadLetterConfiguration": {"TargetType": "NONE"}},
        Tags={"sim2real": CHECK},
    )["QueueDescription"]
    queue_arn = created["QueueARN"]
    ctx.on_cleanup(lambda: _drop_queue(kinesis, queue_arn, 180.0))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kinesis:{re.escape(ctx.region)}:{ctx.account}:queue/\S+",
                        queue_arn), f"QueueARN has the wrong shape: {queue_arn!r}"
    desc = _until(lambda: kinesis.describe_queue(QueueARN=queue_arn)["QueueDescription"],
                  lambda d: d["QueueStatus"] == "ACTIVE", _left(ctx, 180.0), "the queue going ACTIVE")
    assert (desc["QueueName"], desc["QueueAttributes"]["VisibilityTimeoutSeconds"]) == (
        queue_name, _VISIBILITY_S), f"the ACTIVE queue described as {desc!r}"

    kept, acked = f"kept-{queue_name}".encode(), f"acked-{queue_name}".encode()
    put = _put_once_writable(kinesis, _left(ctx, 60.0), StreamName=stream, Records=[
        {"Data": kept, "PartitionKey": "k1"}, {"Data": acked, "PartitionKey": "k2"}])
    assert put["FailedRecordCount"] == 0, f"PutRecords failed {put['FailedRecordCount']} record(s)"

    # Every delivery of each record, with the monotonic bounds of the receive that returned it.
    kept_seen: list[tuple[dict, float, float]] = []
    acked_seen: list[dict] = []

    def receive(wait_s: int = 2) -> tuple[int, int]:
        start = time.monotonic()
        page = kinesis.receive_queue_records(QueueARN=queue_arn, Limit=10, WaitTimeSeconds=wait_s)
        end = time.monotonic()
        for r in page["QueueRecords"]:
            if r["Data"] == kept:
                kept_seen.append((r, start, end))
            elif r["Data"] == acked:
                acked_seen.append(r)
        return len(kept_seen), len(acked_seen)

    # Acknowledge the second record as soon as it is first delivered, well inside its timeout.
    _until(receive, lambda n: n[1] >= 1, _left(ctx, 120.0), "receiving the record to acknowledge")
    assert [r["ReceiveCount"] for r in acked_seen] == [1], (
        f"the first receipt of a record counted {[r['ReceiveCount'] for r in acked_seen]!r}"
    )
    handle = acked_seen[0]["ReceiptHandle"]
    ack = kinesis.acknowledge_queue_records(QueueARN=queue_arn, Entries=[{"ReceiptHandle": handle}])
    assert (ack["Successful"], ack["Failed"]) == ([{"ReceiptHandle": handle}], []), (
        f"acknowledging a fresh receipt answered {ack!r}"
    )

    # Right after a fresh delivery of the kept record, one receive inside its hide window finds no copy.
    known = len(kept_seen)
    _until(receive, lambda n: n[0] > known, _left(ctx, 120.0), "a delivery of the kept record")
    before, hidden_since = len(kept_seen), kept_seen[-1][1]
    inside = receive(wait_s=1)
    # elapsed-bound: the probe must land inside the hide window for its empty answer to mean hidden.
    assert time.monotonic() - hidden_since < _VISIBILITY_S, (
        "the receive meant to land inside the visibility timeout ran past it"
    )
    assert inside[0] == before, (
        f"a receive inside the visibility timeout returned the hidden record {inside[0] - before} time(s)"
    )

    # The kept record comes back twice more; the acknowledged one never does.
    _until(receive, lambda n: n[0] >= before + 2, _left(ctx, 120.0),
           "two redeliveries of the unacknowledged record")
    assert len(acked_seen) == 1, (
        f"the acknowledged record was delivered {len(acked_seen)} times while the other was redelivered"
    )
    for (_, start, _), (_, _, end) in zip(kept_seen, kept_seen[1:]):
        assert end - start >= _VISIBILITY_S, (
            f"a redelivery arrived {end - start:.1f}s after the receipt it follows, inside the "
            f"{_VISIBILITY_S}s visibility timeout"
        )
    records = [r for r, _, _ in kept_seen]
    counts = [r["ReceiveCount"] for r in records]
    assert counts == list(range(1, len(counts) + 1)), (
        f"successive deliveries of one unacknowledged record counted {counts!r}"
    )
    assert {r["RecordId"] for r in records} == {records[0]["RecordId"]}, (
        f"redeliveries of one record carried {len({r['RecordId'] for r in records})} RecordIds"
    )
    assert {r["FirstReceiveTimestamp"] for r in records} == {records[0]["FirstReceiveTimestamp"]}, (
        "FirstReceiveTimestamp changed between deliveries of one record"
    )
    last = records[-1]["ReceiptHandle"]
    done = kinesis.acknowledge_queue_records(QueueARN=queue_arn, Entries=[{"ReceiptHandle": last}])
    assert (done["Successful"], done["Failed"]) == ([{"ReceiptHandle": last}], []), (
        f"acknowledging the redelivered record answered {done!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
