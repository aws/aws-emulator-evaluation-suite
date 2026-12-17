"""insights-coalesce-falls-back-to-a-literal-default."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-coalesce-falls-back-to-a-literal-default"
GROUP = "insights"
SERVICES = ["logs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Two users carry a nickname and two carry none; the literal stands in only for the latter.
_USERS = [{"uid": "u1", "nick": "zed"}, {"uid": "u2"}, {"uid": "u3", "nick": "ivy"}, {"uid": "u4"}]


def _drop_group(logs, name):
    """Delete the log group; only its own not-found answer means it is already gone."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_s(ctx, ceiling):
    """A wait bounded by ``ceiling`` and by what the runner still leaves this check."""
    left = ctx.time_left()
    return ceiling if left is None else max(15.0, min(ceiling, left - 30.0))


def _by_uid(logs, ctx, group, start, end, text):
    """uid -> the ``shown`` value (None when absent) of ``text`` once its query has finished."""
    qid = logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=text)["queryId"]
    assert _UUID.fullmatch(qid or ""), f"StartQuery gave a query id of length {len(qid or '')}, not a UUID"
    stop = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} was still {out['status']!r} when the wait ended")
        time.sleep(1)
    assert out["status"] == "Complete", f"{text!r} finished {out['status']!r}, not 'Complete'"
    rows = [{c["field"]: c["value"] for c in row} for row in out["results"]]
    return {r.get("uid"): r.get("shown") for r in rows}


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """coalesce() takes a literal as an argument: after a field it is the value an event without
    that field gets, string or number, and placed first it wins for every event.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ins-coaldef-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="users")

    base = int(time.time() * 1000) - 20_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="users",
        logEvents=[{"timestamp": base + i, "message": json.dumps(u)} for i, u in enumerate(_USERS)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    start, end = base // 1000 - 600, int(time.time()) + 600
    uids = {u["uid"] for u in _USERS}

    # The field alone, the legal neighbour: events without a nickname have no value. It is re-run
    # until every event has been ingested and is visible to queries.
    bare = "fields uid, coalesce(nick) as shown"
    stop = time.monotonic() + _wait_s(ctx, 180.0)
    for attempt in range(15):
        got = _by_uid(logs, ctx, group, start, end, bare)
        if set(got) == uids:
            break
        if attempt == 14 or time.monotonic() > stop:
            raise AssertionError(f"expected rows for {sorted(uids)!r} from {bare!r}, last {got!r}")
        time.sleep(2)
    want = {u["uid"]: u.get("nick") for u in _USERS}
    assert got == want, f"{bare!r} gave {got!r}; expected {want!r}"

    for literal, shown in (("'anon'", "anon"), ("7", "7")):
        text = f"fields uid, coalesce(nick, {literal}) as shown"
        got = _by_uid(logs, ctx, group, start, end, text)
        want = {u["uid"]: u.get("nick", shown) for u in _USERS}
        assert got == want, f"{text!r} gave {got!r}; expected {want!r}"

    first = "fields uid, coalesce('anon', nick) as shown"
    got = _by_uid(logs, ctx, group, start, end, first)
    want = {uid: "anon" for uid in uids}
    assert got == want, f"{first!r} gave {got!r}; a leading literal is never null, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
