"""insights-isempty-and-isblank-classify-missing-empty-and-whitespace."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-isempty-and-isblank-classify-missing-empty-and-whitespace"
GROUP = "insights"
SERVICES = ["logs"]

# (row key, event body, isempty(v), isblank(v)) per the documented definitions: isempty is 1 for a
# missing or empty field, isblank also for a whitespace-only one.
_CASES = [
    ("e-empty", {"v": ""}, "1", "1"),
    ("e-missing", {}, "1", "1"),
    ("e-spaces", {"v": "   "}, "0", "1"),
    ("e-text", {"v": "ok"}, "0", "0"),
]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _drop_group(logs, name: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _complete(logs, group: str, query: str, budget_s: float) -> list[dict]:
    """Rows of one query run to Complete over the last half hour, @ptr dropped."""
    now = int(time.time())
    qid = logs.start_query(
        logGroupName=group, startTime=now - 1800, endTime=now + 120, queryString=query
    )["queryId"]
    stop = time.monotonic() + budget_s
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{query!r} stayed {got['status']!r} for {budget_s:.0f}s")
        time.sleep(1.0)
    assert got["status"] == "Complete", f"{query!r} ended {got['status']!r}, expected 'Complete'"
    return [{c["field"]: c.get("value") for c in r if c["field"] != "@ptr"} for r in got["results"]]


def _until(ctx, logs, group: str, query: str, done) -> list[dict]:
    """Re-run ``query`` until ``done(rows)``: freshly put events become queryable eventually."""
    stop = time.monotonic() + max(90.0, min(200.0, _time_left(ctx) - 40.0))
    while True:
        rows = _complete(logs, group, query, max(20.0, min(90.0, stop - time.monotonic())))
        if done(rows):
            return rows
        if time.monotonic() > stop:
            raise AssertionError(f"{query!r} never reached the expected rows; last {rows!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """isempty() projects 1 exactly for a missing or empty field and isblank() also for a
    whitespace-only one, and both project 0 for a field with text.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqempty-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="s1")

    t0 = int(time.time() * 1000) - 20_000
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="s1",
        logEvents=[
            {"timestamp": t0 + i, "message": json.dumps({"key": key, **body})}
            for i, (key, body, _, _) in enumerate(_CASES)
        ],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    keys = {c[0] for c in _CASES}

    rows = _until(
        ctx, logs, group, "fields key, isempty(v) as e, isblank(v) as b",
        lambda r: {x.get("key") for x in r} == keys and len(r) == len(keys),
    )
    by_key = {r["key"]: r for r in rows}
    for key, body, want_e, want_b in _CASES:
        got = by_key[key]
        assert got.get("e") == want_e, f"isempty(v) for {body!r} was {got.get('e')!r}, expected {want_e!r}"
        assert got.get("b") == want_b, f"isblank(v) for {body!r} was {got.get('b')!r}, expected {want_b!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
