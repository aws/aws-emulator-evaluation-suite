"""get-records-shard-iterator-length-out-of-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-records-shard-iterator-length-out-of-bounds-rejected"
GROUP = "data-plane"
SERVICES = ["kinesis"]

_PAYLOAD = b"iterator-bounds-probe"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _first_put(kin, **request) -> dict:
    """PutRecord, retried while a just-ACTIVE stream is not yet visible to the data plane."""
    for attempt in range(8):
        try:
            return kin.put_record(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable: the last attempt raises")


def _drop_stream(kin, name: str) -> None:
    _gone_ok(lambda: kin.delete_stream(StreamName=name))
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _read_payloads(kin, iterator: str) -> list[bytes]:
    """Follow ``iterator`` until a batch is empty and the reader has caught up."""
    seen: list[bytes] = []
    for _ in range(20):
        out = kin.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(r["Data"] for r in out["Records"])
        if not out["Records"] and out.get("MillisBehindLatest", 0) == 0 and seen:
            return seen
        iterator = out["NextShardIterator"]
        time.sleep(1)
    return seen


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """GetRecords refuses an empty ShardIterator and one of 513 characters with a validation
    error, while an issued iterator on the same shard still returns the record written to it.
    """
    kin = ctx.client("kinesis")
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-itlen-")

    kin.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    put = _first_put(kin, StreamName=name, Data=_PAYLOAD, PartitionKey="pk-1")
    shard = put["ShardId"]
    issued = kin.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    assert 1 <= len(issued) <= 512, f"an issued iterator has {len(issued)} characters"
    got = _read_payloads(kin, issued)
    assert got == [_PAYLOAD], f"the issued iterator read {got!r}, expected [{_PAYLOAD!r}]"

    empty = _refusal(lambda: raw.get_records(ShardIterator=""))
    assert empty == (
        "ValidationException",
        "1 validation error detected: Value '' at 'shardIterator' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    ), f"an empty ShardIterator answered {empty!r}"

    long_iterator = "A" * 513
    too_long = _refusal(lambda: raw.get_records(ShardIterator=long_iterator))
    assert too_long == (
        "ValidationException",
        f"1 validation error detected: Value '{long_iterator}' at 'shardIterator' failed to "
        "satisfy constraint: Member must have length less than or equal to 512",
    ), f"a 513-character ShardIterator answered {too_long!r}"

    # At 512 characters the length rule passes, so the refusal is about the iterator's content.
    at_limit = _refusal(lambda: raw.get_records(ShardIterator="A" * 512))
    assert at_limit == ("InvalidArgumentException", "Invalid ShardIterator."), (
        f"a well-sized but forged 512-character ShardIterator answered {at_limit!r}"
    )

    again = kin.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    reread = _read_payloads(kin, again)
    assert reread == [_PAYLOAD], (
        f"after the refused reads the shard held {reread!r}, expected [{_PAYLOAD!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
