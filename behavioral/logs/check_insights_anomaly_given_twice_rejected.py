"""insights-anomaly-given-twice-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-anomaly-given-twice-rejected"
GROUP = "insights"
SERVICES = ["logs"]

# Before parsing, the service wraps the query in a source clause of this many characters plus
# the log group's name, so a reported span is offset by both.
_SOURCE_CLAUSE_CHARS = 50
_ONCE = "pattern @message | anomaly"
_ONCE_THEN_SORT = "pattern @message | anomaly | sort @timestamp desc"
_TWICE = "pattern @message | anomaly | anomaly"
_LINES = [f"worker {n} finished batch in {40 + n} ms" for n in range(6)] + [
    f"worker {n} lost its lease" for n in range(3)
]


def _delete_unless_gone(undo):
    """Cleanup that runs ``undo`` and tolerates only the log group already being gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _refusal(call) -> tuple[str, str, str]:
    """(code, message, the request id its envelope names) of the refused ``call``.

    An accepted call fails the check.
    """
    try:
        accepted = call()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        named = re.search(r"; Request ID: ([0-9a-f-]{36}); Proxy: null\)$", message)
        return (exc.response["Error"].get("Code", ""), message,
                named.group(1) if named else "<none named>")
    raise AssertionError(f"StartQuery was expected to refuse the query but returned {accepted!r}")


def _complete_rows(logs, group: str, window: tuple[int, int], text: str) -> list[dict]:
    """The rows of ``text`` over ``window`` once the query is Complete, @ptr dropped."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=window[0], endTime=window[1], queryString=text
    )["queryId"]
    give_up = time.monotonic() + 120
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"}
                    for row in res["results"]]
        assert res["status"] in ("Scheduled", "Running"), (
            f"{text!r} finished as {res['status']!r} instead of Complete"
        )
        assert time.monotonic() < give_up, f"{text!r} was still {res['status']!r} after 120 s"
        time.sleep(1)


def _await_indexed(logs, group: str, window: tuple[int, int], total: int) -> None:
    """Insights indexes asynchronously: re-count until every seeded event is visible."""
    last = None
    for _ in range(25):
        last = _complete_rows(logs, group, window, "stats count(*) as seen")
        if last == [{"seen": str(total)}]:
            return
        time.sleep(2)
    raise AssertionError(
        f"Insights never counted all {total} seeded events in {window!r}; last count {last!r}"
    )


def _texts_started(logs, group: str) -> list[str]:
    """Query strings the service holds as started against ``group``."""
    held, token = [], None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        held.extend(q.get("queryString", "") for q in page.get("queries", []))
        token = page.get("nextToken")
        if not token:
            return held


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`anomaly` may appear once after `pattern`: a second `anomaly` is refused over its own span
    and never starts, while a query with one `anomaly`, alone or followed by `sort`, reaches
    Complete and is listed as started.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Anomaly.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-anom2-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_unless_gone(lambda: logs.delete_log_group(logGroupName=group)))
    logs.create_log_stream(logGroupName=group, logStreamName="workers")
    listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    created_ms = next(g["creationTime"] for g in listed if g["logGroupName"] == group)

    # anomaly refuses a window whose baseline ends before the group's creation, so the window
    # opens on the first whole second after it; Insights leaves events stamped ahead of the
    # clock uncounted, so the events are written once the clock reaches that second, at most
    # one second after the creation.
    opens_s = created_ms // 1000 + 1
    while time.time() < opens_s:
        time.sleep(0.1)
    first_ms = int(time.time() * 1000)
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName="workers",
        logEvents=[{"timestamp": first_ms + i * 20, "message": line}
                   for i, line in enumerate(_LINES)],
    )
    assert "rejectedLogEventsInfo" not in put, f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    window = (opens_s, opens_s + 600)
    _await_indexed(logs, group, window, len(_LINES))

    patterns = _complete_rows(logs, group, window, "pattern @message")
    sampled = sum(int(p.get("@sampleCount", "0")) for p in patterns)
    assert patterns and sampled == len(_LINES), (
        f"pattern found {len(patterns)} pattern(s) sampling {sampled} events, expected all "
        f"{len(_LINES)}: {patterns!r}"
    )
    for text in (_ONCE, _ONCE_THEN_SORT):
        _complete_rows(logs, group, window, text)

    code, message, request_id = _refusal(
        lambda: logs.start_query(logGroupNames=[group], startTime=window[0], endTime=window[1],
                                 queryString=_TWICE)
    )
    opens = _SOURCE_CLAUSE_CHARS + len(group) + _TWICE.rindex("anomaly")
    closes = opens + len("anomaly") - 1
    # The service names the field anomaly adds with a U+FDEF marker before it.
    expected = (f"Ephemeral field is already defined: \ufdefdescription ([{opens},{closes}]) "
                "(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
                f"Request ID: {request_id}; Proxy: null)")
    assert (code, message) == ("MalformedQueryException", expected), (
        f"a repeated anomaly answered {code!r} {message!r}, expected MalformedQueryException "
        f"{expected!r}"
    )

    started = _texts_started(logs, group)
    for text in (_ONCE, _ONCE_THEN_SORT):
        assert any(t.endswith(text) for t in started), (
            f"the accepted query {text!r} is not among the started queries {started!r}"
        )
    assert not any(t.endswith(_TWICE) for t in started), (
        f"the refused repeated-anomaly query was started anyway: {started!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
