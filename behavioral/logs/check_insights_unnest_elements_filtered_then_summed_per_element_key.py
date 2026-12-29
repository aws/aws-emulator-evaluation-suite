"""insights-unnest-elements-filtered-then-summed-per-element-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unnest-elements-filtered-then-summed-per-element-key"
GROUP = "logs-insights-grammar"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Each event lists tenants; a tenant may appear in several events, and only `internal` ones count.
_BATCHES = [
    {"batch": "b1", "tenants": [{"id": "t-red", "kind": "internal", "drops": 3},
                                {"id": "t-blue", "kind": "external", "drops": 40}]},
    {"batch": "b2", "tenants": [{"id": "t-red", "kind": "internal", "drops": 6},
                                {"id": "t-green", "kind": "internal", "drops": 2}]},
    {"batch": "b3", "tenants": [{"id": "t-green", "kind": "internal", "drops": 5},
                                {"id": "t-amber", "kind": "internal", "drops": 1},
                                {"id": "t-blue", "kind": "external", "drops": 9}]},
]
_QUERY = ("fields jsonParse(@message) as doc | unnest doc.tenants into tenant"
          " | filter tenant.kind = \"internal\""
          " | stats sum(tenant.drops) as drops, count(*) as seen by tenant.id | sort drops desc")


def _keep_if_absent(delete):
    """Run ``delete``; only a group that no longer exists is tolerated."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _answer(logs, group, text, window, deadline):
    """Rows of ``text`` over ``window`` once it is terminal, as field maps without the pointer."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    assert _QID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _DONE:
            break
        assert time.monotonic() < deadline, f"{text!r} was still {got['status']!r} at its deadline"
        time.sleep(1)
    assert got["status"] == "Complete", f"{text!r} ended {got['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Records unnest makes from list elements feed filter and stats like events: an element field
    filters them and groups a sum across events, and the sorted totals match a hand computation.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unnest.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lqunnestagg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _keep_if_absent(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="batches")
    base = int(time.time() * 1000) - 20_000
    logs.put_log_events(logGroupName=group, logStreamName="batches", logEvents=[
        {"timestamp": base + i * 100, "message": json.dumps(b)} for i, b in enumerate(_BATCHES)])
    window = (base // 1000 - 300, base // 1000 + 300)
    left = ctx.time_left()
    deadline = time.monotonic() + (150 if left is None else max(30.0, min(150.0, left - 60)))

    while True:
        seen = _answer(logs, group, "stats count(*) as n", window, deadline)
        if seen and seen[0].get("n") == str(len(_BATCHES)):
            break
        assert time.monotonic() < deadline, f"only {seen!r} of {len(_BATCHES)} events became queryable"
        time.sleep(2)

    def expected(keep):
        totals: dict = {}
        for b in _BATCHES:
            for t in b["tenants"]:
                if keep(t):
                    drops, seen_n = totals.get(t["id"], (0, 0))
                    totals[t["id"]] = (drops + t["drops"], seen_n + 1)
        return [(tid, str(d), str(n)) for tid, (d, n) in sorted(totals.items(), key=lambda kv: -kv[1][0])]

    want = expected(lambda t: t["kind"] == "internal")
    rows = _answer(logs, group, _QUERY, window, deadline)
    got = [(r.get("tenant.id"), r.get("drops"), r.get("seen")) for r in rows]
    assert got == want, f"unnest | filter | stats | sort returned {got!r}; hand computation gives {want!r}"

    # The same pipeline without the element filter also sums the external tenants.
    unfiltered = _QUERY.replace(' | filter tenant.kind = "internal"', "")
    every = expected(lambda t: True)
    rows = _answer(logs, group, unfiltered, window, deadline)
    got = [(r.get("tenant.id"), r.get("drops"), r.get("seen")) for r in rows]
    assert got == every, f"unnest | stats | sort returned {got!r}; hand computation gives {every!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
