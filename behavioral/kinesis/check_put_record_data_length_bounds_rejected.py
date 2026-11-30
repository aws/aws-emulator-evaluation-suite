"""put-record-data-length-bounds-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-data-length-bounds-rejected"
GROUP = "record-size"
SERVICES = ["kinesis"]

_DATA_MAX = 10485760


def _refusal(call):
    """The (code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {out!r}")


def _stream_remover(kinesis, name):
    """Delete stream ``name`` and wait until it is gone; only not-found counts as already gone."""

    def remove() -> None:
        try:
            kinesis.delete_stream(StreamName=name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
        )

    return remove


def _drain(kinesis, name, shard_id):
    """Every record in the shard from TRIM_HORIZON, read until a batch is empty and caught up."""
    iterator = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    records: list[dict] = []
    for _ in range(40):
        batch = kinesis.get_records(ShardIterator=iterator)
        records.extend(batch["Records"])
        if not batch["Records"] and batch.get("MillisBehindLatest") == 0:
            return records
        iterator = batch["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"the shard read never caught up; {len(records)} record(s) so far")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a stream whose record size is raised to 10 MiB, PutRecord refuses Data one byte over
    10485760 and stores nothing for it, while empty Data and Data of 10485760 bytes round-trip.
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-prd-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        MaxRecordSizeInKiB=10240,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_stream_remover(kinesis, name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert summary.get("MaxRecordSizeInKiB") == 10240, (
        f"the stream reports MaxRecordSizeInKiB {summary.get('MaxRecordSizeInKiB')!r}, expected 10240"
    )

    got = _refusal(lambda: kinesis.put_record(
        StreamName=name, Data=b"\x5a" * (_DATA_MAX + 1), PartitionKey="z"
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'data' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_DATA_MAX}",
    )
    assert got == want, f"Data of {_DATA_MAX + 1} bytes gave {got!r}, expected {want!r}"

    shard_id = kinesis.put_record(StreamName=name, Data=b"", PartitionKey="z")["ShardId"]
    largest = bytes(range(256)) * (_DATA_MAX // 256)
    kinesis.put_record(StreamName=name, Data=largest, PartitionKey="z")

    stored = sorted(
        (len(r["Data"]), hashlib.sha256(r["Data"]).hexdigest())
        for r in _drain(kinesis, name, shard_id)
    )
    expected = sorted(
        (len(d), hashlib.sha256(d).hexdigest()) for d in (b"", largest)
    )
    assert stored == expected, (
        f"the shard held records of {[n for n, _ in stored]!r} bytes, expected "
        f"{[n for n, _ in expected]!r} with the bytes written"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
