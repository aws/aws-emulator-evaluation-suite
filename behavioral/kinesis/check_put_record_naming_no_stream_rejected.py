"""put-record-naming-no-stream-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-naming-no-stream-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_NO_STREAM = (
    "InvalidArgumentException",
    "Stream arn and stream name can't be empty at the same time",
)


def _gone_or_raise(undo, *missing: str):
    """A cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _drop_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _refused(fn) -> tuple[str, str]:
    """(code, message) of a call that must fail; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted but must be refused; it returned {got!r}")


def _accepted_put(kin, **request) -> dict:
    """PutRecord on a stream that just turned ACTIVE, retried while the shard is not yet routable."""
    for attempt in range(8):
        try:
            return kin.put_record(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2.0, 0.25 * 2**attempt))
    raise AssertionError("unreachable")


def _stored_keys(kin, arn: str) -> dict:
    """Partition key -> set of Data for every record on the stream's only shard."""
    shards = kin.list_shards(StreamARN=arn)["Shards"]
    assert len(shards) == 1, f"a one-shard stream listed {len(shards)} shards"
    it = kin.get_shard_iterator(
        StreamARN=arn, ShardId=shards[0]["ShardId"], ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    found: dict = {}
    for _ in range(15):
        page = kin.get_records(StreamARN=arn, ShardIterator=it, Limit=100)
        for rec in page["Records"]:
            found.setdefault(rec["PartitionKey"], set()).add(rec["Data"])
        it = page.get("NextShardIterator")
        if not it or (not page["Records"] and page.get("MillisBehindLatest") == 0):
            break
        time.sleep(0.3)
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRecord naming neither StreamName nor StreamARN fails InvalidArgumentException and lands
    nowhere, while the same record addressed by name and by ARN is stored once per address form.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecord.html
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-knostream-")

    kin.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_or_raise(lambda: _drop_stream(kin, name), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    by_name = f"{name}-by-name".encode()
    by_arn = f"{name}-by-arn".encode()
    orphan = f"{name}-addressed-nowhere".encode()

    _accepted_put(kin, StreamName=name, PartitionKey="named", Data=by_name)
    kin.put_record(StreamARN=arn, PartitionKey="arn", Data=by_arn)

    got = _refused(lambda: kin.put_record(PartitionKey="unaddressed", Data=orphan))
    assert got == _NO_STREAM, f"PutRecord with no stream identifier gave {got!r}, expected {_NO_STREAM!r}"

    expected = {"named": {by_name}, "arn": {by_arn}}
    deadline = time.monotonic() + 60.0
    stored = _stored_keys(kin, arn)
    while not (stored.get("named") and stored.get("arn")) and time.monotonic() < deadline:
        time.sleep(1.0)
        stored = _stored_keys(kin, arn)
    assert stored == expected, (
        f"the shard holds {stored!r}; expected only the records addressed by name and by ARN "
        f"{expected!r}, and nothing from the unaddressed call"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
