"""put-record-malformed-sequence-number-for-ordering-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-malformed-sequence-number-for-ordering-rejected"
GROUP = "data-plane"
SERVICES = ["kinesis"]

_KEY = "ordered-key"
_PATTERN = "^(0|([1-9]\\d{0,128}))$"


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


def _shard_contents(kin, name: str, shard: str, want: int) -> list[bytes]:
    """Every record on ``shard`` from the trim horizon, read until ``want`` arrive or caught up."""
    it = kin.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen: list[bytes] = []
    for _ in range(20):
        out = kin.get_records(ShardIterator=it, Limit=100)
        seen.extend(r["Data"] for r in out["Records"])
        if len(seen) >= want and not out["Records"] and out.get("MillisBehindLatest", 0) == 0:
            break
        it = out["NextShardIterator"]
        time.sleep(1)
    return seen


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecord refuses a SequenceNumberForOrdering with a leading zero or a non-digit and writes
    nothing, while "0" and a previous record's sequence number are accepted and stored in order.
    """
    kin = ctx.client("kinesis")
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-snfo-")

    kin.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kin, n))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    first = _first_put(kin, StreamName=name, Data=b"first", PartitionKey=_KEY)
    second = kin.put_record(
        StreamName=name, Data=b"second", PartitionKey=_KEY,
        SequenceNumberForOrdering=first["SequenceNumber"],
    )
    assert int(second["SequenceNumber"]) > int(first["SequenceNumber"]), (
        f"ordered put got sequence {second['SequenceNumber']!r}, not above "
        f"{first['SequenceNumber']!r}"
    )
    zero = kin.put_record(
        StreamName=name, Data=b"zero", PartitionKey=_KEY, SequenceNumberForOrdering="0"
    )

    for bad in ("01", "12a"):
        got = _refusal(lambda v=bad: raw.put_record(
            StreamName=name, Data=b"refused-" + v.encode(), PartitionKey=_KEY,
            SequenceNumberForOrdering=v,
        ))
        assert got == (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'sequenceNumberForOrdering' failed "
            f"to satisfy constraint: Member must satisfy regular expression pattern: {_PATTERN}",
        ), f"SequenceNumberForOrdering {bad!r} answered {got!r}"

    stored = _shard_contents(kin, name, first["ShardId"], 3)
    assert stored == [b"first", b"second", b"zero"], (
        f"the shard holds {stored!r}; expected only the three accepted records, in order"
    )
    assert zero["ShardId"] == first["ShardId"], (
        f"one partition key landed on two shards: {first['ShardId']!r} and {zero['ShardId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
