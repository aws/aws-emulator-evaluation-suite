"""insights-strcontains-number-empty-needle-and-absent-field."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-strcontains-number-empty-needle-and-absent-field"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")

_EVENTS = [
    {"id": "a", "num": 4123, "word": "Alpha"},
    {"id": "b", "word": "beta"},
    {"id": "c"},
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
    """strcontains() matches inside a number's digits, an empty search value matches any string,
    a false third argument stays case-sensitive, and an absent field yields no value at all.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-strcontains-ops-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="words")
    at_ms = int(time.time() * 1000)
    put = logs.put_log_events(logGroupName=group, logStreamName="words", logEvents=[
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

    probe = ("fields id, strcontains(num, '12') as digits, strcontains(num, '21') as no_digits, "
             "strcontains(word, '') as empty, strcontains(word, 'alp', false) as strict, "
             "strcontains(nothing, 'a') as missing")
    got = {r.pop("id"): r for r in _finished_rows(logs, group, window, probe, deadline)}
    want = {
        "a": {"digits": "1", "no_digits": "0", "empty": "1", "strict": "0"},
        "b": {"empty": "1", "strict": "0"},
        "c": {},
    }
    assert got == want, f"strcontains per event: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
