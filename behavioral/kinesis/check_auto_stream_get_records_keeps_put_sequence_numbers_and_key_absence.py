"""auto-stream-get-records-keeps-put-sequence-numbers-and-key-absence."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-stream-get-records-keeps-put-sequence-numbers-and-key-absence"
GROUP = "distribution"
SERVICES = ["kinesis"]

_KEY_REQUIRED = (
    "ValidationException",
    "1 validation error detected: Value null at 'partitionKey' failed to satisfy "
    "constraint: Member must not be null",
)
_SEQUENCE = re.compile(r"0|[1-9]\d{0,128}")


def _drop_stream(kinesis, name: str):
    def undo() -> None:
        try:
            kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _ready(ctx, kinesis, name: str) -> dict:
    """The stream summary once it is ACTIVE under AUTO distribution."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 90.0))
    deadline = time.monotonic() + budget
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE" and summary.get("RecordDistributionStrategy") == "AUTO":
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream never reported ACTIVE with AUTO in {budget:.0f}s: "
                f"{summary['StreamStatus']!r} {summary.get('RecordDistributionStrategy')!r}"
            )
        time.sleep(2)


def _first_keyless_put(kinesis, name: str, data: bytes) -> dict:
    """PutRecord with no key. A new stream can answer not-found, and the exact key-required
    refusal, until it and AUTO take hold; both are retried."""
    pause, attempt = 1.0, 0
    while True:
        attempt += 1
        try:
            return kinesis.put_record(StreamName=name, Data=data)
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "ResourceNotFoundException"
            if not (settling or (err["Code"], err.get("Message")) == _KEY_REQUIRED) or attempt >= 15:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 4.0)


def _record_at(kinesis, name: str, shard_id: str, seq: str, *, budget_s: float = 60.0) -> dict:
    """The record GetRecords returns at sequence number ``seq`` of ``shard_id``."""
    iterator = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=seq,
    )["ShardIterator"]
    deadline = time.monotonic() + budget_s
    while True:
        batch = kinesis.get_records(ShardIterator=iterator, Limit=1)
        if batch["Records"]:
            return batch["Records"][0]
        iterator = batch.get("NextShardIterator")
        assert iterator, f"shard {shard_id} closed before sequence number {seq} was read"
        if time.monotonic() > deadline:
            raise AssertionError(f"no record at sequence number {seq} of {shard_id} in {budget_s}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On an AUTO stream GetRecords returns each record under the sequence number its put was
    given, with its data intact, no PartitionKey when the producer sent none, and the original
    key when it sent one.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/service-managed-pk-consuming-getrecords.html
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-kin-auto-")
    kinesis.create_stream(
        StreamName=name,
        StreamModeDetails={"StreamMode": "ON_DEMAND"},
        RecordDistributionStrategy="AUTO",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_drop_stream(kinesis, name))
    _ready(ctx, kinesis, name)

    sent = []  # (data, partition key or None, put answer)
    keyless = b"auto-read-keyless-single"
    sent.append((keyless, None, _first_keyless_put(kinesis, name, keyless)))
    keyed = b"auto-read-keyed-single"
    sent.append((keyed, "device-key-1", kinesis.put_record(
        StreamName=name, Data=keyed, PartitionKey="device-key-1")))

    batch_entries = [
        (b"auto-read-keyless-batch", None),
        (b"auto-read-keyed-batch", "device-key-2"),
    ]
    batch = kinesis.put_records(
        StreamName=name,
        Records=[{"Data": d} if k is None else {"Data": d, "PartitionKey": k} for d, k in batch_entries],
    )
    assert batch["FailedRecordCount"] == 0, f"PutRecords on an AUTO stream failed entries: {batch!r}"
    assert len(batch["Records"]) == len(batch_entries), f"PutRecords answered {batch['Records']!r}"
    for (data, key), answer in zip(batch_entries, batch["Records"]):
        sent.append((data, key, answer))

    for data, key, answer in sent:
        seq = answer.get("SequenceNumber")
        assert isinstance(seq, str) and _SEQUENCE.fullmatch(seq), (
            f"the put of {data!r} answered SequenceNumber {seq!r}"
        )
        assert re.fullmatch(r"shardId-\d{12}", answer.get("ShardId", "")), (
            f"the put of {data!r} answered ShardId {answer.get('ShardId')!r}"
        )
        record = _record_at(kinesis, name, answer["ShardId"], seq)
        assert record["SequenceNumber"] == seq, (
            f"{data!r} was put as {seq} but GetRecords returned it as {record['SequenceNumber']!r}"
        )
        assert record["Data"] == data, f"the record at {seq} holds {record['Data']!r}, sent {data!r}"
        assert record.get("PartitionKey") == key, (
            f"the record for {data!r} came back with PartitionKey {record.get('PartitionKey')!r}; "
            f"the producer sent {key!r}"
        )
        assert record.get("ApproximateArrivalTimestamp") is not None, (
            f"the record for {data!r} came back without ApproximateArrivalTimestamp: {record!r}"
        )

    places = [(answer["ShardId"], answer["SequenceNumber"]) for _, _, answer in sent]
    assert len(set(places)) == len(places), (
        f"distinct records were given one shard position twice: {places!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
