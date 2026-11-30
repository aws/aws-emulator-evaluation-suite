"""insights-coalesce-picks-first-present-field-in-argument-order."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-coalesce-picks-first-present-field-in-argument-order"
GROUP = "insights"
SERVICES = ["logs"]

# Each event carries a key, and some subset of the fields primary / backup.
_EVENTS = [
    {"key": "both", "primary": "p-one", "backup": "b-one"},
    {"key": "backup-only", "backup": "b-two"},
    {"key": "primary-only", "primary": "p-three"},
    {"key": "neither", "other": "o-four"},
]
_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _budget(ctx, cap_s: float) -> float:
    """Seconds a wait may use: at most ``cap_s``, inside what the runner leaves, never below 20."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(20.0, min(cap_s, left - 45.0))


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _answer(logs, ctx, group: str, text: str) -> list[dict]:
    """Rows of ``text`` over the group once the query completes, without the @ptr column."""
    qid = logs.start_query(
        logGroupName=group,
        startTime=int(time.time()) - 1800,
        endTime=int(time.time()) + 600,
        queryString=text,
    )["queryId"]
    assert _QUERY_ID.fullmatch(qid or ""), f"StartQuery returned a query id of {len(qid or '')} chars, not a UUID"
    stop_at = time.monotonic() + _budget(ctx, 120.0)
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] in _DONE:
            break
        if time.monotonic() > stop_at:
            raise AssertionError(f"query {text!r} still {page['status']!r} when its wait ran out")
        time.sleep(1.5)
    assert page["status"] == "Complete", f"query {text!r} ended {page['status']!r}"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in page["results"]]


def _expected(order: tuple[str, ...]) -> dict:
    """key -> the value coalesce over ``order`` yields, or None when no field is present."""
    out = {}
    for event in _EVENTS:
        out[event["key"]] = next((event[f] for f in order if f in event), None)
    return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """coalesce() yields the first of its fields an event carries, so swapping the arguments flips
    the result where both exist, and an event with none of them gets no value.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lq-coalesce-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    stream = "records"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    t0 = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": t0 + i, "message": json.dumps(e)} for i, e in enumerate(_EVENTS)],
    )

    # Ingested events become queryable after a short delay; wait until every one is counted.
    stop_at = time.monotonic() + _budget(ctx, 180.0)
    for attempt in range(1, 21):
        rows = _answer(logs, ctx, group, "stats count(*) as total")
        if rows and rows[0].get("total") == str(len(_EVENTS)):
            break
        if attempt == 20 or time.monotonic() > stop_at:
            raise AssertionError(f"expected {len(_EVENTS)} queryable events, last count rows {rows!r}")
        time.sleep(2)

    for order in (("primary", "backup"), ("backup", "primary")):
        text = f"fields key, coalesce({', '.join(order)}) as picked"
        got = {r.get("key"): r.get("picked") for r in _answer(logs, ctx, group, text)}
        want = _expected(order)
        assert got == want, f"{text!r} yielded {got!r}; expected {want!r}"

    # A single-field coalesce is the identity on that field.
    text = "fields key, coalesce(backup) as picked"
    got = {r.get("key"): r.get("picked") for r in _answer(logs, ctx, group, text)}
    want = _expected(("backup",))
    assert got == want, f"{text!r} yielded {got!r}; expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
