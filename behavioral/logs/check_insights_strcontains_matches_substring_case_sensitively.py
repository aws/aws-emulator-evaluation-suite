"""insights-strcontains-matches-substring-case-sensitively."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-strcontains-matches-substring-case-sensitively"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_EVENTS = {
    "lower": "disk error on sda",
    "upper": "Disk ERROR on sdb",
    "plural": "errors cleared",
    "embedded": "a terrorbyte of noise",
    "none": "all clear",
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query_rows(logs, group: str, start_s: int, end_s: int, text: str, deadline: float) -> list:
    """Run one Insights query to Complete and return its rows as field->value dicts."""
    qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                           queryString=text)["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        status = res["status"]
        if status == "Complete":
            return [{c["field"]: c["value"] for c in row} for row in res["results"]]
        assert status in ("Scheduled", "Running"), f"query {text!r} ended in status {status!r}"
        assert time.monotonic() < deadline, f"query {text!r} still {status!r} at the deadline"
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """strcontains(str, s) is 1 exactly where str holds s in the same case, anywhere in the
    string, and 0 elsewhere; as a filter it keeps exactly those events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-insights-strcontains-")
    stream = "lines"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now_ms = int(time.time() * 1000)
    base = now_ms - 10 * 60_000
    events = [{"timestamp": base + i * 1000, "message": json.dumps({"id": eid, "text": text})}
              for i, (eid, text) in enumerate(_EVENTS.items())]
    put = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    start_s, end_s = base // 1000 - 60, now_ms // 1000 + 60
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)

    # Insights indexes ingested events asynchronously: wait until every event is queryable.
    hits: dict = {}
    for attempt in range(10):
        rows = _query_rows(logs, group, start_s, end_s,
                           'fields id, strcontains(text, "ERROR") as hit', deadline)
        hits = {r.get("id"): r.get("hit") for r in rows}
        if len(hits) == len(_EVENTS) or time.monotonic() > deadline:
            break
        time.sleep(min(2 ** attempt, 10))
    want_hits = {"lower": "0", "upper": "1", "plural": "0", "embedded": "0", "none": "0"}
    assert hits == want_hits, f'strcontains(text, "ERROR") per event was {hits!r}, expected {want_hits!r}'

    kept = {r.get("id") for r in _query_rows(
        logs, group, start_s, end_s, 'filter strcontains(text, "error") | fields id', deadline)}
    assert kept == {"lower", "plural", "embedded"}, (
        f'filter strcontains(text, "error") kept {sorted(kept)!r}, '
        "expected the three events holding the lowercase word, embedded or not"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
