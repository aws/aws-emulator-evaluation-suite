"""put-records-partition-key-does-not-count-toward-the-1-mib-data-ceiling."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-partition-key-does-not-count-toward-the-1-mib-data-ceiling"
GROUP = "record-size"
SERVICES = ["kinesis"]

# Codes a stream answers for a short while after it first reports ACTIVE.
WARMING = {"ResourceNotFoundException", "ResourceInUseException"}

# A stream created without MaxRecordSizeInKiB caps each entry's Data at 1 MiB.
DATA_MAX = 1024 * 1024
KEY_MAX = 256
# The per-entry answer when the shard write rate is exceeded: a pause, not a verdict.
THROTTLED = {"ProvisionedThroughputExceededException"}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _drop_stream(kin, name: str) -> None:
    """Delete the stream once it leaves CREATING, then wait until it is gone."""
    for attempt in range(8):
        try:
            kin.delete_stream(StreamName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _put_one(kin, name: str, data: bytes, key: str) -> str:
    """Write one entry through PutRecords and return its sequence number.

    An entry the shard write rate held back stores nothing, so only that entry is re-sent.
    """
    for attempt in range(6):
        resp = kin.put_records(StreamName=name, Records=[{"Data": data, "PartitionKey": key}])
        entry = resp["Records"][0]
        if "SequenceNumber" in entry:
            assert resp.get("FailedRecordCount", 0) == 0, f"accepted entry counted failed: {resp!r}"
            return entry["SequenceNumber"]
        if entry.get("ErrorCode") in THROTTLED:
            time.sleep(2 ** attempt)
            continue
        raise AssertionError(f"PutRecords refused the {len(data)}-byte entry: {entry!r}")
    raise AssertionError(f"the {len(data)}-byte entry was still held back after 6 attempts")


def _read_shard(kin, name: str, shard_id: str, budget_s: float = 90.0) -> list[dict]:
    """Every record in the shard, read from TRIM_HORIZON until the iterator is caught up."""
    iterator = kin.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    records: list[dict] = []
    deadline = time.monotonic() + budget_s
    while True:
        page = kin.get_records(ShardIterator=iterator, Limit=100)
        records.extend(page["Records"])
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            return records
        if time.monotonic() > deadline:
            raise AssertionError(f"shard read not caught up in {budget_s}s; {len(records)} read")
        iterator = page["NextShardIterator"]
        time.sleep(1)


def _await_addressable(kin, name: str, budget_s: float = 60.0) -> list[dict]:
    """The stream's shards, polled until a stream just reported ACTIVE answers ListShards."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return kin.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in WARMING or time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags(
    "axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """PutRecords stores an entry with empty Data and one with 1 MiB of Data beside a 256-character
    partition key, refusing one more Data byte: the 1 MiB ceiling applies to Data, not to the key.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-recsize-")
    kin.create_stream(
        StreamName=name, ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shard_id = _await_addressable(kin, name)[0]["ShardId"]

    empty_seq = _put_one(kin, name, b"", "key-empty")

    key = "k" * KEY_MAX
    full = (b"0123456789abcdef" * (DATA_MAX // 16 + 1))[:DATA_MAX]
    full_seq = _put_one(kin, name, full, key)

    over = full + b"!"
    got = _refusal(
        lambda: kin.put_records(StreamName=name, Records=[{"Data": over, "PartitionKey": key}])
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'records.1.member.data' failed to satisfy "
        f"constraint: Member must have length less than or equal to {DATA_MAX}",
    )
    assert got == want, f"{len(over)} bytes of Data answered {got!r}, expected {want!r}"

    stored = _read_shard(kin, name, shard_id)
    seen = [(r["SequenceNumber"], len(r["PartitionKey"]), len(r["Data"])) for r in stored]
    assert [s for s, _, _ in seen] == [empty_seq, full_seq], (
        f"the shard holds {seen!r} (sequence, key length, data length); expected exactly the "
        f"empty record and the 1 MiB record"
    )
    assert stored[0]["Data"] == b"" and stored[0]["PartitionKey"] == "key-empty", (
        f"the empty record came back as {len(stored[0]['Data'])} bytes under "
        f"{stored[0]['PartitionKey']!r}"
    )
    assert stored[1]["Data"] == full and stored[1]["PartitionKey"] == key, (
        f"the 1 MiB record came back as {len(stored[1]['Data'])} bytes under a "
        f"{len(stored[1]['PartitionKey'])}-character key, not byte-identical"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
