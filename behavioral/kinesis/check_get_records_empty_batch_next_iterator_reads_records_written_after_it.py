"""get-records-empty-batch-next-iterator-reads-records-written-after-it."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-records-empty-batch-next-iterator-reads-records-written-after-it"
GROUP = "shard-iterators"
SERVICES = ["kinesis"]

_SEQUENCE = re.compile(r"(0|[1-9][0-9]{0,128})")
_SHARD = re.compile(r"shardId-[0-9]{12}")
_KEY = "iterator-chain"
_ANCHOR = b"anchor-before-the-empty-read"
_LATER = (b"written-after-the-empty-read-1", b"written-after-the-empty-read-2")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_active(kinesis, name: str, budget_s: float) -> None:
    """Poll DescribeStreamSummary until the stream is ACTIVE; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
        if status == "ACTIVE":
            return
        time.sleep(2.0)
    raise AssertionError(f"stream {name} never reached ACTIVE; last status {status!r}")


def _read(kinesis, iterator: str) -> dict:
    """One GetRecords call, retried only on the documented per-shard read throttle."""
    for attempt in range(5):
        try:
            return kinesis.get_records(ShardIterator=iterator, Limit=100)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ProvisionedThroughputExceededException":
                raise
            if attempt == 4:
                raise
            time.sleep(1.0 + attempt)
    raise AssertionError("the GetRecords retry loop ended without an answer")


def _follow(kinesis, iterator: str, wanted: set[str], budget_s: float) -> list[dict]:
    """Follow NextShardIterator from ``iterator`` until every sequence in ``wanted`` was read."""
    deadline = time.monotonic() + budget_s
    seen: list[dict] = []
    while True:
        page = _read(kinesis, iterator)
        seen.extend(page["Records"])
        nxt = page.get("NextShardIterator")
        assert isinstance(nxt, str) and 1 <= len(nxt) <= 512, (
            f"GetRecords on an open shard returned NextShardIterator {nxt!r}; expected a 1-512 "
            "character iterator"
        )
        iterator = nxt
        if wanted <= {r["SequenceNumber"] for r in seen}:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s the iterator chain read sequences "
                f"{[r['SequenceNumber'] for r in seen]!r}, still missing {sorted(wanted)!r}"
            )
        time.sleep(1.0)


def _first_put(kinesis, name: str, data: bytes, key: str) -> dict:
    """PutRecord, retried only while a just-ACTIVE stream is not yet visible to the data plane."""
    for attempt in range(10):
        try:
            return kinesis.put_record(StreamName=name, Data=data, PartitionKey=key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(2.0, 0.25 * 2**attempt))
    raise AssertionError("the PutRecord retry loop ended without an answer")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An empty GetRecords batch at the shard tip still returns a NextShardIterator, and following
    it reads the records written afterwards and only those, in sequence order, never the earlier
    record.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_GetRecords.html
    """
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-kds-chain-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: kinesis.delete_stream(StreamName=n, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    left = ctx.time_left()
    left = 300.0 if left is None else left
    _wait_active(kinesis, name, max(30.0, min(240.0, left - 90.0)))

    anchor = _first_put(kinesis, name, _ANCHOR, _KEY)
    anchor_seq, shard_id = anchor["SequenceNumber"], anchor["ShardId"]
    assert _SEQUENCE.fullmatch(anchor_seq), f"PutRecord SequenceNumber {anchor_seq!r} is malformed"
    assert _SHARD.fullmatch(shard_id), f"PutRecord ShardId {shard_id!r} is malformed"

    start = kinesis.get_shard_iterator(
        StreamName=name,
        ShardId=shard_id,
        ShardIteratorType="AFTER_SEQUENCE_NUMBER",
        StartingSequenceNumber=anchor_seq,
    )["ShardIterator"]
    assert isinstance(start, str) and 1 <= len(start) <= 512, f"bad ShardIterator {start!r}"

    empty = _read(kinesis, start)
    for _ in range(4):
        if not empty["Records"]:
            break
        # Only a producer-side duplicate of the anchor can follow it before the later writes.
        stray = [r["Data"] for r in empty["Records"] if r["Data"] != _ANCHOR]
        assert not stray, f"nothing but the anchor was written, yet GetRecords returned {stray!r}"
        time.sleep(1.0)
        empty = _read(kinesis, empty["NextShardIterator"])
    assert empty["Records"] == [], (
        f"reads past the anchor never reached an empty batch; last {empty['Records']!r}"
    )
    assert empty.get("MillisBehindLatest") == 0, (
        f"an empty read at the tip reported MillisBehindLatest {empty.get('MillisBehindLatest')!r}"
    )
    after_empty = empty.get("NextShardIterator")
    assert isinstance(after_empty, str) and 1 <= len(after_empty) <= 512, (
        f"an empty batch on an open shard returned NextShardIterator {after_empty!r}"
    )

    later = [
        kinesis.put_record(StreamName=name, Data=data, PartitionKey=_KEY)["SequenceNumber"]
        for data in _LATER
    ]
    assert all(_SEQUENCE.fullmatch(s) for s in later), f"malformed sequence numbers {later!r}"
    assert int(anchor_seq) < int(later[0]) < int(later[1]), (
        f"sequence numbers on one shard did not increase: anchor {anchor_seq}, later {later}"
    )

    chain = _follow(kinesis, after_empty, set(later), max(20.0, min(90.0, left - 120.0)))
    chain_seqs = [r["SequenceNumber"] for r in chain]
    assert anchor_seq not in chain_seqs, (
        f"the iterator from the empty batch re-read the earlier record: read {chain_seqs!r}"
    )
    # Every record the chain reads was written after the empty batch; a producer-side retry of
    # a later write may add a copy under its own sequence number, so payloads are compared.
    foreign = [r["Data"] for r in chain if r["Data"] not in _LATER]
    assert not foreign, f"the iterator chain read records not written after it: {foreign!r}"
    assert set(later) <= set(chain_seqs), (
        f"the iterator chain read {chain_seqs!r}; expected it to include {later!r}"
    )
    assert all(int(a) < int(b) for a, b in zip(chain_seqs, chain_seqs[1:])), (
        f"the iterator chain read sequences out of order: {chain_seqs!r}"
    )
    by_seq = {r["SequenceNumber"]: r["Data"] for r in chain}
    assert [by_seq[s] for s in later] == list(_LATER), (
        f"the later records read back as {[by_seq[s] for s in later]!r}; expected {list(_LATER)!r}"
    )

    # The anchor is still in the shard: a fresh iterator at it reads all three records.
    fresh = kinesis.get_shard_iterator(
        StreamName=name,
        ShardId=shard_id,
        ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=anchor_seq,
    )["ShardIterator"]
    whole = _follow(kinesis, fresh, {anchor_seq, *later}, 60.0)
    whole_data = {r["SequenceNumber"]: r["Data"] for r in whole}
    assert whole_data.get(anchor_seq) == _ANCHOR, (
        f"a fresh AT_SEQUENCE_NUMBER read of the anchor returned {whole_data.get(anchor_seq)!r}"
    )
    assert [whole_data[s] for s in later] == list(_LATER), (
        f"a fresh read from the anchor returned the later records as "
        f"{[whole_data[s] for s in later]!r}; expected {list(_LATER)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
