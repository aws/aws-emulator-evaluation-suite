"""insights-dedup-on-a-nested-json-key-keeps-the-first-in-sort-order."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-dedup-on-a-nested-json-key-keeps-the-first-in-sort-order"
GROUP = "insights"
SERVICES = ["logs"]

_FINAL = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _rows(logs, group, window, query, budget):
    """Rows of ``query`` once it is Complete, as field-to-value dicts without @ptr."""
    qid = logs.start_query(
        logGroupName=group, startTime=window[0], endTime=window[1], queryString=query
    )["queryId"]
    assert _UUID.fullmatch(qid or ""), f"StartQuery returned queryId {qid!r}"
    stop = time.monotonic() + budget
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _FINAL:
            break
        assert time.monotonic() < stop, f"{query!r} still {res['status']!r} after {budget:.0f}s"
        time.sleep(1)
    assert res["status"] == "Complete", f"{query!r} ended {res['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """dedup on a nested JSON key keeps one event per value, the first in the sort order before it,
    so reversing the sort swaps which event survives; an event lacking the key is kept.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Dedup.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-dedupnest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="requests")

    # Written out of seq order, so neither sort direction matches the ingestion order.
    t0 = int(time.time() * 1000) - 120_000
    records = [(5, "east"), (2, "west"), (7, "east"), (1, "east"), (9, "west"), (3, None), (6, "north")]
    events = []
    for i, (seq, region) in enumerate(records):
        req = {"region": region} if region else {"zone": "z1"}
        events.append({"timestamp": t0 + i * 1000, "message": json.dumps({"seq": seq, "req": req})})
    put = logs.put_log_events(logGroupName=group, logStreamName="requests", logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    window = (now - 900, now + 60)

    def expected(descending):
        kept, seen = [], set()
        for seq, region in sorted(records, reverse=descending):
            if region is None:
                kept.append({"seq": str(seq)})
            elif region not in seen:
                seen.add(region)
                kept.append({"seq": str(seq), "req.region": region})
        return kept

    for direction in ("asc", "desc"):
        query = f"fields seq, req.region | sort seq {direction} | dedup req.region"
        want = expected(direction == "desc")
        left = ctx.time_left()
        budget = 150.0 if left is None else max(20.0, min(150.0, left - 40.0))
        until = time.monotonic() + budget
        while True:
            got = _rows(logs, group, window, query, budget)
            if got == want or time.monotonic() >= until:
                break
            time.sleep(2)  # ingested events become queryable shortly after the put
        assert got == want, f"{query!r} returned {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
