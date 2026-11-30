"""on-demand-stream-records-round-trip-across-every-open-shard."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "on-demand-stream-records-round-trip-across-every-open-shard"
GROUP = "data-plane"
SERVICES = ["kinesis"]

_ACTIVE_DEADLINE_S = 120
_READ_DEADLINE_S = 90

#: Distinct partition keys so the records spread across shards.
_EVENTS = [{"ticker": t, "price": p, "seq": i}
           for i, (t, p) in enumerate([("AMZN", 181.5), ("MSFT", 410.25), ("AAPL", 189.0),
                                       ("TSLA", 177.75), ("NVDA", 905.1), ("META", 488.0),
                                       ("GOOG", 152.3), ("NFLX", 610.4), ("ORCL", 125.6),
                                       ("INTC", 30.9), ("AMD", 160.2), ("IBM", 168.8)])]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Every record PutRecords accepts on an on-demand stream is read back once, unchanged, from
    exactly the shard PutRecords reported, and the union over all shards is the whole batch.
    """
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-scn-flk-src-")
    kin.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"})
    ctx.on_cleanup(lambda: ctx.client("kinesis").delete_stream(
        StreamName=name, EnforceConsumerDeletion=True))
    _await_stream(kin, name, _ACTIVE_DEADLINE_S)

    put = _put_when_routable(lambda: kin.put_records(StreamName=name, Records=[
        {"Data": json.dumps(e).encode(), "PartitionKey": e["ticker"]} for e in _EVENTS]))
    assert put["FailedRecordCount"] == 0, f"PutRecords failed records: {put['Records']!r}"
    assert len(put["Records"]) == len(_EVENTS), (
        f"PutRecords answered {len(put['Records'])} entries for {len(_EVENTS)} records"
    )
    routed = {e["seq"]: r["ShardId"] for e, r in zip(_EVENTS, put["Records"])}

    shard_ids = []
    kwargs = {"StreamName": name}
    while True:
        page = kin.list_shards(**kwargs)
        shard_ids.extend(s["ShardId"] for s in page["Shards"])
        if not page.get("NextToken"):
            break
        kwargs = {"NextToken": page["NextToken"]}
    assert set(routed.values()) <= set(shard_ids), (
        f"PutRecords routed to shards {sorted(set(routed.values()))!r}, not all among the stream's "
        f"shards {shard_ids!r}"
    )

    iters = {sid: kin.get_shard_iterator(StreamName=name, ShardId=sid,
                                         ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
             for sid in shard_ids}
    seen: list[tuple[str, dict, str]] = []
    deadline = time.monotonic() + _READ_DEADLINE_S
    while True:
        for sid in shard_ids:
            if iters[sid] is None:
                continue
            resp = kin.get_records(ShardIterator=iters[sid], Limit=100)
            for rec in resp["Records"]:
                seen.append((sid, json.loads(rec["Data"]), rec["PartitionKey"]))
            iters[sid] = resp.get("NextShardIterator")
        if len(seen) >= len(_EVENTS):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"read {len(seen)} of {len(_EVENTS)} records within {_READ_DEADLINE_S}s: {seen!r}")
        time.sleep(1.0)

    assert len(seen) == len(_EVENTS), f"read {len(seen)} records for {len(_EVENTS)} put: {seen!r}"
    got = sorted((d["seq"], d["ticker"], d["price"]) for _, d, _ in seen)
    want = sorted((e["seq"], e["ticker"], e["price"]) for e in _EVENTS)
    assert got == want, f"the records read back {got!r} differ from those put {want!r}"
    misrouted = [(d["seq"], sid, routed[d["seq"]]) for sid, d, _ in seen if routed[d["seq"]] != sid]
    assert misrouted == [], f"records read from a shard other than PutRecords reported: {misrouted!r}"
    keys = [(d["ticker"], pk) for _, d, pk in seen if d["ticker"] != pk]
    assert keys == [], f"partition keys did not survive the round trip: {keys!r}"


def _await_stream(kin, name: str, timeout_s: float) -> dict:
    """Poll every view this check reads until all agree the stream is usable.

    DescribeStreamSummary can report ACTIVE while ListShards still answers ResourceInUseException.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        last = None
        try:
            summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
            last = summary["StreamStatus"]
            if last == "ACTIVE":
                kin.list_shards(StreamName=name)
                kin.describe_stream(StreamName=name, Limit=1)
                return summary
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ResourceInUseException",
                                                     "ResourceNotFoundException"):
                raise
            last = exc.response["Error"]["Code"]
        if time.monotonic() >= deadline:
            raise AssertionError(f"stream {name} not usable within {timeout_s}s; last: {last!r}")
        time.sleep(2.0)


def _put_when_routable(fn, timeout_s: float = 60.0):
    """Retry only ResourceNotFoundException, which PutRecords answers for seconds after the stream
    reports ACTIVE. Any other error is raised at once."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or \
                    time.monotonic() >= deadline:
                raise
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
