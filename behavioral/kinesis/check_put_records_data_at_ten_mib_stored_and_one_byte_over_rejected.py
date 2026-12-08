"""put-records-data-at-ten-mib-stored-and-one-byte-over-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-data-at-ten-mib-stored-and-one-byte-over-rejected"
GROUP = "large-records"
SERVICES = ["kinesis"]

LARGE_KIB = 10240
CEILING = LARGE_KIB * 1024
NOT_YET_ADDRESSABLE = {"ResourceNotFoundException", "ResourceInUseException"}


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _remove_stream(kin, stream: str) -> None:
    """Delete the stream, waiting out a transitional status, then wait until it is gone."""
    for attempt in range(5):
        try:
            kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
            break
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 4:
                raise
            time.sleep(min(2 ** attempt, 4))
    kin.get_waiter("stream_not_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


def _payload(size: int) -> bytes:
    """``size`` bytes of a repeating, position-dependent pattern."""
    block = bytes(range(256))
    return (block * (size // 256 + 1))[:size]


def _write(kin, stream: str, data: bytes, key: str) -> dict:
    """Store one PutRecords entry; a fresh shard bursts to take one maximum-size record."""
    answer = kin.put_records(StreamName=stream, Records=[{"Data": data, "PartitionKey": key}])
    entry = answer["Records"][0]
    assert "SequenceNumber" in entry and answer.get("FailedRecordCount", 0) == 0, (
        f"the {len(data)}-byte entry was not stored: {entry!r}, "
        f"FailedRecordCount {answer.get('FailedRecordCount')!r}"
    )
    return entry


def _all_records(kin, stream: str, shard: str, budget_s: float) -> list[dict]:
    """Every record of ``shard`` from TRIM_HORIZON until a read is empty and caught up."""
    it = kin.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    found: list[dict] = []
    deadline = time.monotonic() + budget_s
    while True:
        page = kin.get_records(ShardIterator=it)
        found.extend(page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            return found
        assert time.monotonic() < deadline, (
            f"the shard read was not caught up in {budget_s:.0f}s; {len(found)} record(s) read"
        )
        it = page["NextShardIterator"]
        time.sleep(1)


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """On a stream whose maximum record size is 10240 KiB, PutRecords stores 10 MiB of Data
    byte-identical and refuses one byte more with ValidationException, storing nothing for it.

    Reference: https://docs.aws.amazon.com/streams/latest/dev/large-records.html
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-bigrec-")
    kin.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        MaxRecordSizeInKiB=LARGE_KIB, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda s=stream: _remove_stream(kin, s))
    kin.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    summary = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert summary.get("MaxRecordSizeInKiB") == LARGE_KIB, (
        f"the stream reports MaxRecordSizeInKiB {summary.get('MaxRecordSizeInKiB')!r}, "
        f"expected {LARGE_KIB}"
    )

    shards: list[dict] = []
    for attempt in range(10):
        try:
            shards = kin.list_shards(StreamName=stream)["Shards"]
            break
        except ClientError as err:
            if err.response["Error"]["Code"] not in NOT_YET_ADDRESSABLE or attempt == 9:
                raise
            time.sleep(2)
    assert len(shards) == 1, f"a one-shard stream lists {len(shards)} shard(s)"
    shard = shards[0]["ShardId"]

    over = _payload(CEILING + 1)
    got = _refused(
        lambda: kin.put_records(StreamName=stream, Records=[{"Data": over, "PartitionKey": "o"}])
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'records.1.member.data' failed to satisfy "
        f"constraint: Member must have length less than or equal to {CEILING}",
    )
    assert got == want, f"{len(over)} bytes of Data answered {got!r}, expected {want!r}"

    full = _payload(CEILING)
    entry = _write(kin, stream, full, "k")
    assert entry.get("ShardId") == shard, (
        f"the stored entry names shard {entry.get('ShardId')!r}, expected the only shard"
    )

    left = ctx.time_left()
    stored = _all_records(kin, stream, shard, 120.0 if left is None else max(30.0, left - 60.0))
    assert [r["SequenceNumber"] for r in stored] == [entry["SequenceNumber"]], (
        f"the shard holds {len(stored)} record(s) with sizes {[len(r['Data']) for r in stored]!r}; "
        f"expected only the accepted {CEILING}-byte record"
    )
    back = stored[0]["Data"]
    same = hashlib.sha256(back).digest() == hashlib.sha256(full).digest()
    assert len(back) == CEILING and same, (
        f"the stored record came back as {len(back)} bytes that differ from the "
        f"{CEILING} bytes written"
    )
    assert stored[0]["PartitionKey"] == "k", (
        f"the stored record carries partition key {stored[0]['PartitionKey']!r}, expected 'k'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
