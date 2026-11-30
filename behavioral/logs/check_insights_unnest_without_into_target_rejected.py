"""insights-unnest-without-into-target-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-unnest-without-into-target-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

# tag -> the list each event carries under "parts".
_PLANTED = {"order-1": ["sku-a", "sku-b", "sku-c"], "order-2": ["sku-d"]}

_PARSE = "fields jsonParse(@message) as doc"
_NO_INTO = f"{_PARSE} | unnest doc.parts"
_INTO_NOTHING = f"{_PARSE} | unnest doc.parts into"
_LEGAL = f"{_PARSE} | unnest doc.parts into part | display part.sku, tag"

_ENVELOPE = re.compile(r" \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
                       r"Request ID: ([0-9a-f-]{36}); Proxy: null\)$")
# Positions count in the query as the service rewrites it: 50 characters plus the group name
# precede the submitted text.
_REWRITE_PREFIX = 50


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` was refused with; an accepted call raises, quoting what came back."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected StartQuery to be refused, it returned {out!r}")


def _enveloped(detail: str, message: str) -> str:
    """``detail`` in the service's error envelope, carrying the request id the message names."""
    found = _ENVELOPE.search(message)
    rid = found.group(1) if found else "<no request id>"
    return (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`unnest <list>` with no `into <name>` target is refused with MalformedQueryException at end of
    input, while the same command with its target flattens each list into one row per element.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Unnest.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-unnest-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="orders")

    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="orders",
        logEvents=[
            {"timestamp": now_ms - 30_000 + i * 100,
             "message": json.dumps({"tag": tag, "parts": [{"sku": s} for s in skus]})}
            for i, (tag, skus) in enumerate(_PLANTED.items())
        ],
    )
    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 600
    _wait_indexed(logs, group, start_s, end_s, len(_PLANTED))

    # Positive control first: the legal neighbour yields one row per list element.
    rows = _insights(logs, group, start_s, end_s, _LEGAL)
    partial = [r for r in rows if "tag" not in r or "part.sku" not in r]
    assert not partial, f"unnest ... into part gave rows lacking tag or part.sku: {partial!r}"
    got = sorted((r["tag"], r["part.sku"]) for r in rows)
    want = sorted((tag, s) for tag, skus in _PLANTED.items() for s in skus)
    assert got == want, f"unnest ... into part gave (tag, sku) rows {got!r}, expected {want!r}"

    # Each refusal points at end of input: just past the submitted text in the rewritten query.
    for text in (_NO_INTO, _INTO_NOTHING):
        code, msg = _refusal(
            lambda t=text: logs.start_query(
                logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=t
            )
        )
        pos = _REWRITE_PREFIX + len(group) + len(text)
        expected = _enveloped(f"unexpected symbol found <EOF> at line 1 and position {pos}", msg)
        assert (code, msg) == ("MalformedQueryException", expected), (
            f"query {text!r} refused with {code!r} {msg!r}, expected MalformedQueryException {expected!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
