"""put-record-response-names-the-md5-owning-shard-and-the-stored-sequence-number."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-response-names-the-md5-owning-shard-and-the-stored-sequence-number"
GROUP = "data-plane"
SERVICES = ["kinesis"]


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


def _owner(shards: list[dict], key: str) -> str:
    """The shard whose hash key range holds the MD5 of ``key`` as a 128-bit integer."""
    h = int(hashlib.md5(key.encode("utf-8")).hexdigest(), 16)
    owners = [
        s["ShardId"] for s in shards
        if int(s["HashKeyRange"]["StartingHashKey"]) <= h <= int(s["HashKeyRange"]["EndingHashKey"])
    ]
    assert len(owners) == 1, f"hash {h} of {key!r} is owned by {owners!r} of {shards!r}"
    return owners[0]


def _read_shard(kin, name: str, shard_id: str, budget_s: float) -> list[dict]:
    """Every record on the shard, read until a batch is empty and the reader is caught up."""
    it = kin.get_shard_iterator(
        StreamName=name, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    out: list[dict] = []
    deadline = time.monotonic() + budget_s
    while True:
        resp = kin.get_records(ShardIterator=it)
        out.extend(resp["Records"])
        if not resp["Records"] and resp.get("MillisBehindLatest") == 0:
            return out
        it = resp.get("NextShardIterator")
        assert it, f"open shard {shard_id} returned no NextShardIterator"
        assert time.monotonic() < deadline, f"shard {shard_id} was not read to its end in time"
        time.sleep(0.5)


def _first_record(kin, it: str, budget_s: float) -> list[tuple[str, bytes]]:
    """The first record an iterator yields, following empty batches until one arrives."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = kin.get_records(ShardIterator=it, Limit=1)
        if resp["Records"]:
            return [(r["SequenceNumber"], r["Data"]) for r in resp["Records"]]
        it = resp.get("NextShardIterator")
        assert it, "an AT_SEQUENCE_NUMBER iterator on an open shard returned no next iterator"
        assert time.monotonic() < deadline, "an AT_SEQUENCE_NUMBER read yielded no record in time"
        time.sleep(0.5)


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutRecord on an unencrypted two-shard stream returns the shard owning the key's MD5 hash and
    a decimal SequenceNumber GetRecords reports for that record on that shard only, and no
    EncryptionType field.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-putresp-")

    kin.create_stream(
        StreamName=name, ShardCount=2, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=name: _delete_stream(kin, n), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    shards = _list_shards(kin, name)
    assert len(shards) == 2, f"a two-shard stream listed {len(shards)} shards: {shards!r}"
    shard_ids = [s["ShardId"] for s in shards]
    assert all(re.fullmatch(r"shardId-\d{12}", i) for i in shard_ids), (
        f"ListShards returned ShardIds {shard_ids!r}"
    )
    assert len(set(shard_ids)) == 2, f"ListShards returned one ShardId twice: {shard_ids!r}"
    summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    assert summary["EncryptionType"] == "NONE", (
        f"a stream created without encryption reports {summary['EncryptionType']!r}"
    )

    # One key per shard, chosen by MD5 so each lands on a different shard.
    keys: dict[str, str] = {}
    for i in range(64):
        key = f"route-{i}"
        keys.setdefault(_owner(shards, key), key)
        if len(keys) == 2:
            break
    assert len(keys) == 2, f"no key among 64 reached both shards: {keys!r}"

    puts: dict[str, dict] = {}
    for shard_id, key in sorted(keys.items()):
        data = f"payload-for-{key}".encode()
        resp = kin.put_record(StreamName=name, Data=data, PartitionKey=key)
        puts[key] = {"resp": resp, "data": data, "owner": shard_id}

    for key, p in puts.items():
        resp = p["resp"]
        fields = sorted(k for k in resp if k != "ResponseMetadata")
        assert fields == ["SequenceNumber", "ShardId"], (
            f"PutRecord on an unencrypted stream returned fields {fields!r}, expected only "
            f"SequenceNumber and ShardId"
        )
        assert resp["ShardId"] == p["owner"], (
            f"PutRecord for key {key!r} returned ShardId {resp['ShardId']!r}, expected the MD5 "
            f"owner {p['owner']!r}"
        )
        assert re.fullmatch(r"[1-9]\d{0,128}", resp["SequenceNumber"]), (
            f"SequenceNumber {resp['SequenceNumber']!r} is not a decimal sequence number"
        )

    left = ctx.time_left()
    budget = 60.0 if left is None else max(15.0, min(60.0, (left - 90.0) / 2))
    for shard_id in sorted(keys):
        stored = _read_shard(kin, name, shard_id, budget)
        on_shard = {r["SequenceNumber"]: (r["PartitionKey"], r["Data"]) for r in stored}
        for key, p in puts.items():
            seq = p["resp"]["SequenceNumber"]
            if p["owner"] == shard_id:
                assert on_shard.get(seq) == (key, p["data"]), (
                    f"shard {shard_id} holds {on_shard.get(seq)!r} at the SequenceNumber PutRecord "
                    f"returned for {key!r}; expected {(key, p['data'])!r}"
                )
            else:
                assert seq not in on_shard, (
                    f"the record put under {key!r} also appears on shard {shard_id}"
                )

    for key, p in puts.items():
        it = kin.get_shard_iterator(
            StreamName=name, ShardId=p["owner"], ShardIteratorType="AT_SEQUENCE_NUMBER",
            StartingSequenceNumber=p["resp"]["SequenceNumber"],
        )["ShardIterator"]
        got = _first_record(kin, it, budget)
        assert got == [(p["resp"]["SequenceNumber"], p["data"])], (
            f"an AT_SEQUENCE_NUMBER read from the returned SequenceNumber of {key!r} gave {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
