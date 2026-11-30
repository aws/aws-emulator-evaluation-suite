"""put-records-partition-key-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-partition-key-length-bounds-rejected"
GROUP = "partition-key"
SERVICES = ["kinesis"]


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
        batch = kinesis.get_records(ShardIterator=iterator, Limit=1000)
        records.extend(batch["Records"])
        if not batch["Records"] and batch.get("MillisBehindLatest") == 0:
            return records
        iterator = batch["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"the shard read never caught up; {len(records)} record(s) so far")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutRecords refuses a whole batch holding a 257-character or an empty partition key and
    writes none of it, while keys of 1 and 256 characters are stored and read back unchanged.
    """
    kinesis = ctx.client("kinesis")
    # The SDK checks minimum lengths itself; the empty key has to reach the service to be graded.
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-prk-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_stream_remover(kinesis, name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    too_long = "L" * 257
    got = _refusal(lambda: kinesis.put_records(StreamName=name, Records=[
        {"Data": b"refused-long", "PartitionKey": "a"},
        {"Data": b"refused-long", "PartitionKey": too_long},
    ]))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'records.2.member.partitionKey' "
        "failed to satisfy constraint: Member must have length less than or equal to 256",
    )
    assert got == want, f"a 257-character partition key gave {got!r}, expected {want!r}"

    got = _refusal(lambda: raw.put_records(StreamName=name, Records=[
        {"Data": b"refused-empty", "PartitionKey": ""},
    ]))
    want = (
        "ValidationException",
        "1 validation error detected: Value '' at 'records.1.member.partitionKey' "
        "failed to satisfy constraint: Member must have length greater than or equal to 1",
    )
    assert got == want, f"an empty partition key gave {got!r}, expected {want!r}"

    at_limit = "K" * 256
    accepted = kinesis.put_records(StreamName=name, Records=[
        {"Data": b"kept-short", "PartitionKey": "s"},
        {"Data": b"kept-long", "PartitionKey": at_limit},
    ])
    assert accepted.get("FailedRecordCount", 0) == 0, (
        f"keys of 1 and 256 characters were not all accepted: {accepted['Records']!r}"
    )
    shard_id = accepted["Records"][0]["ShardId"]

    stored = sorted((r["PartitionKey"], r["Data"]) for r in _drain(kinesis, name, shard_id))
    assert stored == sorted([("s", b"kept-short"), (at_limit, b"kept-long")]), (
        f"the shard held {[(len(k), d) for k, d in stored]!r} as (key length, data), "
        "expected only the two accepted records"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
