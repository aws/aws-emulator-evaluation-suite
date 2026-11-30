"""put-record-megabyte-burst-throttled-and-refused-record-absent."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-megabyte-burst-throttled-and-refused-record-absent"
GROUP = "throughput"
SERVICES = ["kinesis"]

THROTTLE = "ProvisionedThroughputExceededException"
_RECORD_BYTES = 1024 * 1024 - 64  # leaves room for the partition key inside one MiB
_MAX_PUTS = 24


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_writable(kds, stream: str) -> None:
    """Poll until the new stream takes a write; its data plane can lag ACTIVE briefly."""
    for attempt in range(10):
        try:
            kds.list_shards(StreamName=stream)
            kds.put_record(StreamName=stream, Data=b"ready", PartitionKey="ready")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(2)
    raise AssertionError(f"stream {stream!r} refused writes for 20 s after reaching ACTIVE")


def _drop_stream(kds, name: str) -> None:
    kds.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kds.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _blob(label: str) -> bytes:
    head = label.encode() + b"|"
    return head + b"z" * (_RECORD_BYTES - len(head))


def _put(kds, stream: str, data: bytes):
    """('ok', response) or (code, message) for one PutRecord."""
    try:
        return "ok", kds.put_record(StreamName=stream, Data=data, PartitionKey="hot")
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")


def _read_after(kds, stream: str, shard_id: str, seq: str) -> list[tuple[bytes, str]]:
    """(label, sequence) of every record after ``seq``, read to the tip."""
    it = kds.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="AFTER_SEQUENCE_NUMBER",
        StartingSequenceNumber=seq,
    )["ShardIterator"]
    found: list[tuple[bytes, str]] = []
    for _ in range(20):
        page = kds.get_records(ShardIterator=it, Limit=5)
        found.extend((bytes(r["Data"]).split(b"|", 1)[0], r["SequenceNumber"])
                     for r in page["Records"])
        it = page.get("NextShardIterator")
        if not page["Records"] and page.get("MillisBehindLatest") == 0:
            return found
        if it is None:
            break
    raise AssertionError(f"the read after the checkpoint never reached the tip; saw {found!r}")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Back-to-back one-MiB PutRecord calls to a one-shard stream exceed its write throughput:
    the refused call answers ProvisionedThroughputExceededException with an exact message, its
    record never lands, and the identical call accepted later lands exactly once."""
    kds = ctx.client("kinesis")
    raw = ctx.client("kinesis", config=Config(retries={"max_attempts": 1, "mode": "standard"}))
    stream = ctx.unique_name("sim2real-put-rate-")
    kds.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kds, stream), "ResourceNotFoundException"))
    kds.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _await_writable(kds, stream)

    last_ok = None
    refusal = None
    for i in range(_MAX_PUTS):
        status, body = _put(raw, stream, _blob(f"burst-{i}"))
        if status != "ok":
            refusal = (status, body, i)
            break
        last_ok = body
    assert last_ok is not None, f"the first one-MiB PutRecord was refused: {refusal!r}"
    assert refusal is not None, (
        f"{_MAX_PUTS} back-to-back one-MiB PutRecord calls to one shard were all accepted; "
        f"expected {THROTTLE} past the shard's write throughput"
    )
    code, message, refused_index = refusal
    shard_id, checkpoint = last_ok["ShardId"], last_ok["SequenceNumber"]
    assert code == THROTTLE, f"the refused PutRecord answered {code!r} ({message!r})"
    want = f"Rate exceeded for shard {shard_id} in stream {stream} under account {ctx.account}."
    assert message == want, f"throttle message was {message!r}, expected {want!r}"

    # Restore: the identical record, sent again once the shard has capacity.
    retry_label = f"burst-{refused_index}"
    accepted = None
    for attempt in range(8):
        status, body = _put(raw, stream, _blob(retry_label))
        if status == "ok":
            accepted = body
            break
        assert status == THROTTLE, f"the resent PutRecord answered {status!r} ({body!r})"
        time.sleep(min(2.0, 0.5 * 2 ** attempt))
    assert accepted is not None, "the resent PutRecord was still throttled after backing off"

    after = _read_after(kds, stream, shard_id, checkpoint)
    assert after == [(retry_label.encode(), accepted["SequenceNumber"])], (
        f"records after the last accepted burst record were {after!r}; expected only the resent "
        f"record, once, at the sequence number its PutRecord returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
