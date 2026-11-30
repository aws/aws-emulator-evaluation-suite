"""get-shard-iterator-burst-on-one-shard-throttled-with-exact-message."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-shard-iterator-burst-on-one-shard-throttled-with-exact-message"
GROUP = "throughput"
SERVICES = ["kinesis"]

THROTTLE = "ProvisionedThroughputExceededException"
# Five transactions per second per open shard is the documented ceiling; 60 calls across ten
# callers is a bounded burst that stops at the first refusal.
_CALLERS = 10
_BURST = 60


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


def _iterator_or_refusal(kds, stream: str, shard_id: str, seq: str):
    """('ok', iterator) or (code, message) for one AT_SEQUENCE_NUMBER iterator request."""
    try:
        it = kds.get_shard_iterator(
            StreamName=stream, ShardId=shard_id, ShardIteratorType="AT_SEQUENCE_NUMBER",
            StartingSequenceNumber=seq,
        )["ShardIterator"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return "ok", it


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetShardIterator past five calls per second on one shard is refused with
    ProvisionedThroughputExceededException and an exact message, and once the rate falls the
    identical request returns an iterator that reads the shard's record."""
    kds = ctx.client("kinesis")
    raw = ctx.client("kinesis", config=Config(retries={"max_attempts": 1, "mode": "standard"}))
    stream = ctx.unique_name("sim2real-gsi-rate-")
    kds.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kds, stream), "ResourceNotFoundException"))
    kds.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    _await_writable(kds, stream)
    payload = f"iterator-target-{stream}".encode()
    put = kds.put_record(StreamName=stream, Data=payload, PartitionKey="k")
    shard_id, seq = put["ShardId"], put["SequenceNumber"]

    outcomes: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=_CALLERS) as pool:
        while len(outcomes) < _BURST and not any(o[0] != "ok" for o in outcomes):
            wave = [pool.submit(_iterator_or_refusal, raw, stream, shard_id, seq)
                    for _ in range(_CALLERS)]
            outcomes.extend(f.result() for f in wave)

    refused = [o for o in outcomes if o[0] != "ok"]
    accepted = [o for o in outcomes if o[0] == "ok"]
    assert accepted, f"no GetShardIterator call in the burst succeeded: {outcomes[:3]!r}"
    assert refused, (
        f"all {len(outcomes)} GetShardIterator calls fired in waves of {_CALLERS} succeeded; "
        f"expected {THROTTLE} past five per second on one shard"
    )
    codes = sorted({c for c, _ in refused})
    assert codes == [THROTTLE], f"refused calls carried codes {codes!r}, expected only {THROTTLE!r}"
    want = (
        f"Rate exceeded for shard {shard_id} in stream {stream} under account {ctx.account}."
    )
    messages = sorted({m for _, m in refused})
    assert messages == [want], f"throttle messages were {messages!r}, expected [{want!r}]"

    # Recovery: the identical request, backed off, returns a usable iterator.
    outcome = ("", "")
    for attempt in range(8):
        outcome = _iterator_or_refusal(raw, stream, shard_id, seq)
        if outcome[0] == "ok":
            break
        assert outcome[0] == THROTTLE, f"the backed-off request answered {outcome!r}"
        time.sleep(min(2.0, 0.5 * 2 ** attempt))
    assert outcome[0] == "ok", f"GetShardIterator still refused after backing off: {outcome!r}"
    page = kds.get_records(ShardIterator=outcome[1], Limit=1)
    got = [(bytes(r["Data"]), r["SequenceNumber"]) for r in page["Records"]]
    assert got == [(payload, seq)], (
        f"the recovered iterator read {got!r}, expected the one record at its sequence number"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
