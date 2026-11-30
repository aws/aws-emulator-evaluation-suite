"""approximate-arrival-timestamp-has-millisecond-precision."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approximate-arrival-timestamp-has-millisecond-precision"
GROUP = "data-plane"
SERVICES = ['kinesis']

@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Every record's ApproximateArrivalTimestamp is a whole number of milliseconds, and an
    AT_TIMESTAMP iterator at that value starts at that record.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_GetRecords.html
    """
    kin = ctx.client("kinesis")
    stream = _stream(ctx)
    seqs = [_put_record_once_ready(kin, stream["name"], b"ts-%d" % i) for i in range(3)]
    recs = _all_records(kin, stream["name"])
    assert [r["SequenceNumber"] for r in recs] == seqs, f"read back {recs!r}"
    micros = [r["ApproximateArrivalTimestamp"].microsecond for r in recs]
    assert all(m % 1000 == 0 for m in micros), f"arrival timestamps carry sub-millisecond parts: {micros!r}"
    shard = kin.list_shards(StreamName=stream["name"])["Shards"][0]["ShardId"]
    it = kin.get_shard_iterator(StreamName=stream["name"], ShardId=shard, ShardIteratorType="AT_TIMESTAMP",
                                Timestamp=recs[1]["ApproximateArrivalTimestamp"])["ShardIterator"]
    first = kin.get_records(ShardIterator=it)["Records"][0]["SequenceNumber"]
    assert int(first) <= int(seqs[1]), f"AT_TIMESTAMP at the second record's arrival started at {first!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _put_record_once_ready(kin, name, data, attempts=10, interval_s=2.0) -> str:
    """PutRecord, retrying ResourceNotFoundException while the data plane catches up to a
    stream the control plane already reports ACTIVE."""
    for attempt in range(attempts):
        try:
            return kin.put_record(StreamName=name, Data=data, PartitionKey="k")["SequenceNumber"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
            time.sleep(interval_s)


def _stream(ctx, shards=1) -> dict:
    """A provisioned stream of ours with ``shards`` shards, ACTIVE, its delete registered."""
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-ks-")
    kin.create_stream(StreamName=name, ShardCount=shards,
                      StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=name,
                                                       EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    return {"name": name, "arn": desc["StreamARN"]}


def _all_records(kin, name) -> list:
    """Every record on every shard of ``name``, from TRIM_HORIZON."""
    out = []
    for shard in kin.list_shards(StreamName=name)["Shards"]:
        it = kin.get_shard_iterator(StreamName=name, ShardId=shard["ShardId"],
                                    ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        while it:
            page = kin.get_records(ShardIterator=it, Limit=1000)
            out.extend(page["Records"])
            if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
                break
            it = page.get("NextShardIterator")
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
