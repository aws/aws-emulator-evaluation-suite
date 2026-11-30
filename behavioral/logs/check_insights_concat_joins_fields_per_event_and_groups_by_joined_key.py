"""insights-concat-joins-fields-per-event-and-groups-by-joined-key."""
from __future__ import annotations

import json
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-concat-joins-fields-per-event-and-groups-by-joined-key"
GROUP = "insights"
SERVICES = ["logs"]

_STOPPED = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")


def _drop(action, *not_found: str):
    """Teardown: raise unless the failure is one of the resource's not-found codes."""

    def fire() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return fire


def _limit(ctx, most: float) -> float:
    left = ctx.time_left()
    return most if left is None else max(15.0, min(most, left - 30.0))


def _query(logs, group: str, text: str, budget: float) -> list[dict]:
    now = int(time.time())
    qid = logs.start_query(logGroupNames=[group], startTime=now - 1800, endTime=now + 120,
                           queryString=text)["queryId"]
    stop = time.monotonic() + budget
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _STOPPED:
            break
        assert time.monotonic() < stop, f"{text!r} still {got['status']!r} after {budget:.0f}s"
        time.sleep(1)
    assert got["status"] == "Complete", f"{text!r} ended {got['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """concat() joins its arguments per event (strings, numbers, an absent field as nothing), a single
    argument returns it unchanged, and stats can group by the joined value with exact counts."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqcat-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="edge")
    events = [
        {"seq": 1, "host": "alpha", "verb": "GET", "port": 80, "zone": "a"},
        {"seq": 2, "host": "alpha", "verb": "PUT", "port": 443},
        {"seq": 3, "host": "beta", "verb": "GET", "port": 80, "zone": "b"},
        {"seq": 4, "host": "alpha", "verb": "GET", "port": 8080, "zone": "a"},
        {"seq": 5, "host": "beta", "verb": "GET", "port": 443, "zone": "c"},
    ]
    t0 = int(time.time() * 1000) - 80_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="edge",
        logEvents=[{"timestamp": t0 + i * 300, "message": json.dumps(e)} for i, e in enumerate(events)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"

    # Expected values are computed from the events written above.
    per_event = "fields seq, concat(host, '/', verb, ':', port, zone) as joined | sort seq asc"
    want_rows = [
        {"seq": str(e["seq"]), "joined": f"{e['host']}/{e['verb']}:{e['port']}{e.get('zone', '')}"}
        for e in events
    ]
    budget = _limit(ctx, 150.0)
    stop = time.monotonic() + budget
    rows = _query(logs, group, per_event, budget)
    while len(rows) < len(events) and time.monotonic() < stop:
        time.sleep(2)  # ingested events become queryable shortly after the put
        rows = _query(logs, group, per_event, budget)
    assert rows == want_rows, f"{per_event!r} returned {rows!r}; expected {want_rows!r}"

    single = "fields seq, concat(host) as h | sort seq asc"
    rows = _query(logs, group, single, budget)
    want_single = [{"seq": str(e["seq"]), "h": e["host"]} for e in events]
    assert rows == want_single, f"{single!r} returned {rows!r}; expected {want_single!r}"

    grouped = "fields concat(host, '-', verb) as hv | stats count() as hits by hv | sort hv asc"
    tally = Counter(f"{e['host']}-{e['verb']}" for e in events)
    want_grouped = [{"hv": k, "hits": str(tally[k])} for k in sorted(tally)]
    rows = _query(logs, group, grouped, budget)
    assert rows == want_grouped, f"{grouped!r} returned {rows!r}; expected {want_grouped!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
