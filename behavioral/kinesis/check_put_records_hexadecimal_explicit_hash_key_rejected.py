"""put-records-hexadecimal-explicit-hash-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-hexadecimal-explicit-hash-key-rejected"
GROUP = "partitioning"
SERVICES = ["kinesis"]


def _reject_pair(call):
    """(code, message) of the error ``call`` raises; raise if it is accepted instead."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the batch was accepted: {accepted!r}")


def _tear_down(kinesis, stream: str) -> None:
    try:
        kinesis.delete_stream(StreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _drain(kinesis, stream: str, shard: str, expect: int) -> list:
    """Every payload from TRIM_HORIZON, read until ``expect`` are seen and the tip is reached."""
    it = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    got: list = []
    for _ in range(25):
        page = kinesis.get_records(ShardIterator=it, Limit=100)
        got.extend(bytes(r["Data"]) for r in page["Records"])
        if len(got) >= expect and page.get("MillisBehindLatest") == 0 and not page["Records"]:
            return got
        it = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"read {got!r} without reaching the tip after {expect} record(s)")


def _settled(call):
    """Run ``call``, retrying the not-found a just-ACTIVE stream may still answer on its write path."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(0.25 * 2 ** attempt)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutRecords refuses the whole batch when one entry's ExplicitHashKey is not a plain decimal,
    so none of its records land; the same batch with decimal keys is stored in full.
    """
    kinesis = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-kin-ehk-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda s=stream: _tear_down(kinesis, s))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shard = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"][0]["ShardId"]

    bad_key = "0x10"
    got = _reject_pair(lambda: _settled(lambda: kinesis.put_records(StreamName=stream, Records=[
        {"Data": b"refused-a", "PartitionKey": "pk", "ExplicitHashKey": "0"},
        {"Data": b"refused-b", "PartitionKey": "pk", "ExplicitHashKey": bad_key},
    ])))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{bad_key}' at 'records.2.member.explicitHashKey' "
        "failed to satisfy constraint: Member must satisfy regular expression pattern: "
        "^(0|([1-9]\\d{0,38}))$",
    )
    assert got == expected, f"a hexadecimal ExplicitHashKey answered {got!r}, expected {expected!r}"

    stored = _settled(lambda: kinesis.put_records(StreamName=stream, Records=[
        {"Data": b"kept-a", "PartitionKey": "pk", "ExplicitHashKey": "0"},
        {"Data": b"kept-b", "PartitionKey": "pk", "ExplicitHashKey": "16"},
    ]))
    assert stored["FailedRecordCount"] == 0, f"the decimal batch reported {stored!r}"
    assert [r["ShardId"] for r in stored["Records"]] == [shard, shard], (
        f"the decimal batch landed on {[r.get('ShardId') for r in stored['Records']]!r}"
    )

    payloads = _drain(kinesis, stream, shard, 2)
    assert payloads == [b"kept-a", b"kept-b"], (
        f"the shard holds {payloads!r}; only the decimal batch, in order, should be there"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
