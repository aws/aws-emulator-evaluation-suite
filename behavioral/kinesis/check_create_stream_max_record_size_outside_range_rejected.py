"""create-stream-max-record-size-outside-range-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stream-max-record-size-outside-range-rejected"
GROUP = "stream-creation"
SERVICES = ["kinesis"]

_MIB = 1024 * 1024


def _blocked(call) -> tuple[str, str]:
    """What ``call`` was refused with, as (code, message); being accepted fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request should have been refused; it returned {result!r}")


def _erase(kin, stream: str) -> None:
    """Request deletion of ``stream``; only not-found means it is already gone."""
    try:
        kin.delete_stream(StreamName=stream)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _all_gone(kin, streams: list[str]) -> None:
    """Wait, within one shared bound, until every stream in ``streams`` no longer exists."""
    waiter = kin.get_waiter("stream_not_exists")
    for stream in streams:
        waiter.wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 20})


def _active(kin, stream: str) -> dict:
    """The stream's summary once it reports ACTIVE."""
    cutoff = time.monotonic() + 180
    while True:
        try:
            summary = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            summary = {"StreamStatus": "NOT_VISIBLE"}
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > cutoff:
            raise AssertionError(f"stream {summary['StreamStatus']!r} after 180s, never ACTIVE")
        time.sleep(3)


def _read_back(kin, stream: str, shard: str) -> list[bytes]:
    """All payloads in ``shard`` from TRIM_HORIZON to the tip, after the first has arrived."""
    it = kin.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    found: list[bytes] = []
    for _ in range(30):
        batch = kin.get_records(ShardIterator=it)
        found.extend(r["Data"] for r in batch["Records"])
        if found and not batch["Records"] and batch.get("MillisBehindLatest") == 0:
            return found
        it = batch["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"read {len(found)} record(s) without reaching the shard tip")


def _listed_with(kin, own: str) -> set[str]:
    """ListStreams' names across pages, polled until ``own`` shows up."""
    end = time.monotonic() + 60
    while True:
        names: set[str] = set()
        for page in kin.get_paginator("list_streams").paginate():
            names.update(page["StreamNames"])
        if own in names:
            return names
        if time.monotonic() > end:
            raise AssertionError("a created stream was still absent from ListStreams after 60s")
        time.sleep(3)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CreateStream takes a MaxRecordSizeInKiB of 1024 through 10240 and refuses 1023 and 10241,
    creating nothing; a stream made at 10240 stores and returns a record larger than 1 MiB.
    """
    kin = ctx.client("kinesis", config=Config(parameter_validation=False))
    base = {
        "ShardCount": 1,
        "StreamModeDetails": {"StreamMode": "PROVISIONED"},
        "Tags": {"sim2real": CHECK},
    }

    small = ctx.unique_name("sim2real-mrs-")
    large = ctx.unique_name("sim2real-mrs-")
    refused: list[str] = []
    # Runs last: the per-stream deletes below are issued first, then all are awaited together.
    ctx.on_cleanup(lambda: _all_gone(kin, [large, small, *refused]))
    for size, bound in ((1023, "greater than or equal to 1024"),
                        (10241, "less than or equal to 10240")):
        name = ctx.unique_name("sim2real-mrs-")
        refused.append(name)
        # Registered before the call so a wrongly accepted create is still removed.
        ctx.on_cleanup(lambda s=name: _erase(kin, s))
        answer = _blocked(
            lambda n=name, v=size: kin.create_stream(StreamName=n, MaxRecordSizeInKiB=v, **base)
        )
        assert answer == (
            "ValidationException",
            f"1 validation error detected: Value '{size}' at 'maxRecordSizeInKiB' failed to "
            f"satisfy constraint: Member must have value {bound}",
        ), f"MaxRecordSizeInKiB={size} answered {answer!r}"

    kin.create_stream(StreamName=small, MaxRecordSizeInKiB=1024, **base)
    ctx.on_cleanup(lambda s=small: _erase(kin, s))
    kin.create_stream(StreamName=large, MaxRecordSizeInKiB=10240, **base)
    ctx.on_cleanup(lambda s=large: _erase(kin, s))

    for stream, size in ((small, 1024), (large, 10240)):
        reported = _active(kin, stream).get("MaxRecordSizeInKiB")
        assert reported == size, f"a stream created at {size} KiB reports {reported!r}"

    listed = _listed_with(kin, large)
    leaked = [n for n in refused if n in listed]
    assert leaked == [], f"ListStreams shows {len(leaked)} stream(s) for refused requests"

    payload = hashlib.sha256(b"large record").digest() * (3 * _MIB // 64)
    put = kin.put_record(StreamName=large, Data=payload, PartitionKey="big")
    stored = _read_back(kin, large, put["ShardId"])
    assert len(stored) == 1 and stored[0] == payload, (
        f"read back {[len(b) for b in stored]!r} byte record(s), expected one of {len(payload)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
