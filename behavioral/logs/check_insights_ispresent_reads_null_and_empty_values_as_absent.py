"""insights-ispresent-reads-null-and-empty-values-as-absent."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-ispresent-reads-null-and-empty-values-as-absent"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")

# One event per field state: every value kind, nested keys, and nothing at all.
_EVENTS = [
    {"id": "full", "nul": None, "blank": "", "zero": 0, "off": False, "obj": {"k": "val"}},
    {"id": "sparse", "obj": {"other": 1}},
    {"id": "bare"},
]


def _gone_ok(undo, *missing):
    """Cleanup that calls ``undo`` and swallows only the codes in ``missing``."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _budget(ctx, cap_s: float) -> float:
    """A wait bound inside what the runner leaves this check."""
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 45.0))


def _finished_rows(logs, group, window, text, deadline):
    """Rows of one query run to completion, as {field: value} without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            assert res["status"] == "Complete", f"{text!r} ended as {res['status']!r}"
            return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"}
                    for row in res["results"]]
        assert time.monotonic() < deadline, f"{text!r} still {res['status']!r} at the deadline"
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ispresent() is 0 for a JSON null or an empty string and 1 for 0 and false, and on a dotted
    path is 1 only where the nested key exists, in both fields and filter.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ispresent-states-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="states")
    at_ms = int(time.time() * 1000)
    put = logs.put_log_events(logGroupName=group, logStreamName="states", logEvents=[
        {"timestamp": at_ms + i, "message": json.dumps(e)} for i, e in enumerate(_EVENTS)])
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put!r}"
    window = (at_ms // 1000 - 600, at_ms // 1000 + 60)

    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        rows = _finished_rows(logs, group, window, "stats count(*) as n", deadline)
        if rows and rows[0].get("n") == str(len(_EVENTS)):
            break
        assert time.monotonic() < deadline, f"Insights never counted all events: {rows!r}"
        time.sleep(2.0)  # new events reach Insights asynchronously

    probe = ("fields id, ispresent(nul) as p_nul, ispresent(blank) as p_blank, "
             "ispresent(zero) as p_zero, ispresent(off) as p_off, ispresent(obj.k) as p_k, "
             "ispresent(obj.zz) as p_zz")
    got = {r.pop("id"): r for r in _finished_rows(logs, group, window, probe, deadline)}
    absent = {"p_nul": "0", "p_blank": "0", "p_zero": "0", "p_off": "0", "p_k": "0", "p_zz": "0"}
    want = {
        "full": {"p_nul": "0", "p_blank": "0", "p_zero": "1", "p_off": "1", "p_k": "1",
                 "p_zz": "0"},
        "sparse": absent,
        "bare": absent,
    }
    assert got == want, f"ispresent per event and field: expected {want!r}, got {got!r}"

    kept = _finished_rows(logs, group, window, "filter ispresent(obj.other) | fields id", deadline)
    assert kept == [{"id": "sparse"}], f"filter ispresent(obj.other) kept {kept!r}, expected sparse"
    kept = _finished_rows(logs, group, window, "filter ispresent(blank) | fields id", deadline)
    assert kept == [], f"filter ispresent(blank) on an empty-string value kept {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
