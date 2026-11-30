"""insights-count-distinct-counts-unique-values-per-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-count-distinct-counts-unique-values-per-group"
GROUP = "insights-grammar"
SERVICES = ["logs"]

# (service, user) per planted event; None means the event carries no user field.
_PLANTED = [
    ("api", "ana"), ("api", "ana"), ("api", "ben"), ("api", "cleo"),
    ("batch", "dev"), ("batch", "dev"), ("batch", None),
    ("cron", "eli"),
]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _insights(logs, group: str, start_s: int, end_s: int, text: str) -> list[dict]:
    """Rows of a completed Logs Insights query, each a field->value dict without @ptr."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=text
    )["queryId"]
    deadline = time.monotonic() + 120
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] == "Complete":
            return [
                {f["field"]: f["value"] for f in row if f["field"] != "@ptr"}
                for row in got["results"]
            ]
        assert got["status"] in ("Scheduled", "Running"), (
            f"query {text!r} ended {got['status']!r}, not Complete"
        )
        assert time.monotonic() < deadline, f"query {text!r} still {got['status']!r} after 120 s"
        time.sleep(1)


def _wait_indexed(logs, group: str, start_s: int, end_s: int, want: int) -> None:
    """Poll until Insights counts every planted event; ingestion is asynchronous."""
    seen = None
    for _ in range(25):
        seen = _insights(logs, group, start_s, end_s, "stats count(*) as n")
        if seen == [{"n": str(want)}]:
            return
        time.sleep(2)
    raise AssertionError(f"Insights never counted {want} events; last answer {seen!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`stats count_distinct(f) by g` counts each group's unique values of f, ignoring events without f,
    agrees with `countDistinct`, and differs from `count(f)` and `count(*)` exactly where values repeat.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-cdistinct-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="events")

    now_ms = int(time.time() * 1000)
    events = []
    for i, (svc, user) in enumerate(_PLANTED):
        body = {"svc": svc, "seq": i}
        if user is not None:
            body["user"] = user
        events.append({"timestamp": now_ms - 60_000 + i * 100, "message": json.dumps(body)})
    logs.put_log_events(logGroupName=group, logStreamName="events", logEvents=events)

    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 600
    _wait_indexed(logs, group, start_s, end_s, len(_PLANTED))

    expected = []
    for svc in sorted({s for s, _ in _PLANTED}):
        users = [u for s, u in _PLANTED if s == svc]
        present = [u for u in users if u is not None]
        expected.append({
            "svc": svc,
            "d": str(len(set(present))),
            "d2": str(len(set(present))),
            "c": str(len(present)),
            "n": str(len(users)),
        })

    rows = _insights(
        logs, group, start_s, end_s,
        "stats count_distinct(user) as d, countDistinct(user) as d2, count(user) as c, "
        "count(*) as n by svc | sort svc asc",
    )
    assert rows == expected, f"per-service counts {rows!r}, hand computation gives {expected!r}"

    bare = _insights(logs, group, start_s, end_s, "stats count_distinct(user) by svc | sort svc asc")
    want_bare = [{"svc": e["svc"], "count_distinct(user)": e["d"]} for e in expected]
    assert bare == want_bare, (
        f"unaliased count_distinct rows {bare!r}, expected column 'count_distinct(user)' as {want_bare!r}"
    )

    overall = _insights(logs, group, start_s, end_s, "stats count_distinct(user) as d")
    all_users = {u for _, u in _PLANTED if u is not None}
    assert overall == [{"d": str(len(all_users))}], (
        f"ungrouped count_distinct gave {overall!r}, expected {len(all_users)} distinct users"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
