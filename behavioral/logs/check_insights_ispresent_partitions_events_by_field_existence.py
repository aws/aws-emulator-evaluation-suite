"""insights-ispresent-partitions-events-by-field-existence."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "insights-ispresent-partitions-events-by-field-existence"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _rows(ctx, logs, group, window, text):
    """Completed result rows of one Insights query as {field: value}, with @ptr dropped."""
    left = ctx.time_left()
    budget_s = max(20.0, min(60.0, (left if left is not None else 240.0) * 0.25))
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    deadline = time.monotonic() + budget_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{text!r} was still {res['status']!r} after {budget_s:.0f}s")
        time.sleep(1.0)
    assert res["status"] == "Complete", f"{text!r} finished as {res['status']!r}, not 'Complete'"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in res["results"]]


def _seqs(rows):
    return [int(r["seq"]) for r in rows]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ispresent(f) is 1 exactly on the events that carry field f and 0 on the rest, in fields,
    filter and stats by alike, and summing it agrees with count(f).

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-insights-present-")
    stream = ctx.unique_name("src-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: logs.delete_log_group(logGroupName=g))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    docs = [
        {"seq": 1, "tier": "gold"},
        {"seq": 2, "zone": "north"},
        {"seq": 3, "tier": "silver", "zone": "south"},
        {"seq": 4},
        {"seq": 5, "tier": "bronze"},
    ]
    plain = "a plain text line with no structured fields"
    t0 = int(time.time() * 1000) - 60_000
    events = [{"timestamp": t0 + i * 1000, "message": json.dumps(d)} for i, d in enumerate(docs)]
    events.append({"timestamp": t0 + len(docs) * 1000, "message": plain})
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
    window = (t0 // 1000 - 300, int(time.time()) + 300)

    # Ingestion into Insights is asynchronous: re-count until every event is queryable.
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, (left if left is not None else 240.0) * 0.5)
    while True:
        counted = _rows(ctx, logs, group, window, "stats count(*) as n")
        n = int(float(counted[0]["n"])) if counted else 0
        if n >= len(events) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert n == len(events), f"expected {len(events)} events visible to Insights, counted {n}"

    with_tier = [d["seq"] for d in docs if "tier" in d]
    with_zone = [d["seq"] for d in docs if "zone" in d]

    # Per event, ispresent() is 1 where the field exists and 0 where it does not, the
    # unstructured line (sorted last, having no seq) included.
    rows = _rows(ctx, logs, group, window,
                 "fields @timestamp, seq, ispresent(tier) as t, ispresent(zone) as z "
                 "| sort @timestamp asc")
    got = [(r.get("seq"), r.get("t"), r.get("z")) for r in rows]
    want = [(str(d["seq"]), "1" if "tier" in d else "0", "1" if "zone" in d else "0") for d in docs]
    want.append((None, "0", "0"))
    assert got == want, f"(seq, ispresent(tier), ispresent(zone)) per event: expected {want!r}, got {got!r}"

    got = _seqs(_rows(ctx, logs, group, window, "filter ispresent(tier) | fields seq | sort seq asc"))
    assert got == with_tier, f"filter ispresent(tier): expected seq {with_tier!r}, got {got!r}"

    rows = _rows(ctx, logs, group, window, "stats count(*) as n by ispresent(zone) as hz | sort hz asc")
    split = [(r.get("hz"), int(float(r["n"]))) for r in rows]
    want = [("0", len(events) - len(with_zone)), ("1", len(with_zone))]
    assert split == want, f"count(*) by ispresent(zone): expected {want!r}, got {split!r}"

    got = _rows(ctx, logs, group, window,
                "stats sum(ispresent(tier)) as present, count(tier) as counted, count(zone) as zones")
    triple = tuple(int(float(got[0][k])) for k in ("present", "counted", "zones")) if got else None
    want = (len(with_tier), len(with_tier), len(with_zone))
    assert triple == want, (
        f"sum(ispresent(tier)), count(tier), count(zone): expected {want!r}, got {triple!r} from {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
