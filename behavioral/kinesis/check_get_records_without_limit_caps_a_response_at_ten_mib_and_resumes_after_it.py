"""get-records-without-limit-caps-a-response-at-ten-mib-and-resumes-after-it."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-records-without-limit-caps-a-response-at-ten-mib-and-resumes-after-it"
GROUP = "data-plane"
SERVICES = ["kinesis"]

_TEN_MIB = 10 * 1024 * 1024
_RECORD_BYTES = 1_000_000
_RECORD_COUNT = 12  # 12 MB of payload: more than one response may carry


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stream(kin, name: str) -> None:
    """Delete the stream, backing off while it is still CREATING; at most 5 tries."""
    delay = 1.0
    for attempt in range(5):
        try:
            kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 4:
                raise
            time.sleep(delay)
            delay *= 2


def _throttled(fn):
    """Call ``fn``, backing off on the per-shard throughput refusal; at most 10 attempts."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ProvisionedThroughputExceededException":
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _list_shards(kin, name: str) -> list[dict]:
    """ListShards, retried while a just-ACTIVE stream is not yet visible to it; at most 10 tries."""
    delay = 1.0
    for attempt in range(10):
        try:
            return kin.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One GetRecords call with no Limit returns at most 10 MiB of data, so 12 MB on a shard needs
    more than one call; following NextShardIterator reads every record once, in put order.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-tenmib-")

    kin.create_stream(
        StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=name: _delete_stream(kin, n), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shard_id = _list_shards(kin, name)[0]["ShardId"]
    assert re.fullmatch(r"shardId-\d{12}", shard_id), f"ListShards returned ShardId {shard_id!r}"

    sent: list[tuple[str, bytes]] = []
    for i in range(_RECORD_COUNT):
        body = (b"%02d" % i) * (_RECORD_BYTES // 2)
        put = _throttled(
            lambda b=body, i=i: kin.put_record(StreamName=name, Data=b, PartitionKey=f"p{i}")
        )
        assert re.fullmatch(r"[1-9]\d{0,128}", put["SequenceNumber"]), (
            f"PutRecord SequenceNumber {put['SequenceNumber']!r} is not a decimal sequence number"
        )
        sent.append((put["SequenceNumber"], body))
    sent_seqs = [s for s, _ in sent]
    assert len(set(sent_seqs)) == _RECORD_COUNT, f"PutRecord reused a sequence number: {sent_seqs!r}"

    iterator = kin.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    batches: list[list[dict]] = []
    seen: dict[str, bytes] = {}
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 90.0)))
    while True:
        resp = _throttled(lambda it=iterator: kin.get_records(ShardIterator=it))
        records = resp["Records"]
        if records:
            batches.append(records)
            for r in records:
                seen.setdefault(r["SequenceNumber"], r["Data"])
        iterator = resp.get("NextShardIterator")
        if set(sent_seqs) <= set(seen) and not records and resp.get("MillisBehindLatest") == 0:
            break
        assert iterator, f"the open shard returned no NextShardIterator after {len(seen)} records"
        assert time.monotonic() < deadline, (
            f"read {len(seen)} of {_RECORD_COUNT} records before the read deadline"
        )
        time.sleep(1.0)

    sizes = [sum(len(r["Data"]) + len(r["PartitionKey"].encode()) for r in b) for b in batches]
    assert all(size <= _TEN_MIB for size in sizes), (
        f"a GetRecords response without Limit carried more than {_TEN_MIB} bytes: sizes {sizes!r}"
    )
    assert len(batches) >= 2, (
        f"{_RECORD_COUNT * _RECORD_BYTES} bytes came back in {len(batches)} response(s) of sizes "
        f"{sizes!r}; at most {_TEN_MIB} bytes fit in one"
    )
    order = [r["SequenceNumber"] for b in batches for r in b]
    assert len(order) == len(set(order)), f"a chained read returned a record twice: {order!r}"
    # A retried put may store an extra copy under a new sequence number; compare only ours.
    ours = [s for s in order if s in set(sent_seqs)]
    assert ours == sent_seqs, (
        f"the chained reads returned sequence numbers {ours!r}, expected each put in put "
        f"order {sent_seqs!r}"
    )
    mismatched = [s for s, body in sent if seen[s] != body]
    assert mismatched == [], f"records whose bytes differ from what was put: {mismatched!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
