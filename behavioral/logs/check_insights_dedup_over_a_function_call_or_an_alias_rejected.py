"""insights-dedup-over-a-function-call-or-an-alias-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-dedup-over-a-function-call-or-an-alias-rejected"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_STOPPED = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_CODE = "MalformedQueryException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(start) -> tuple[str, str]:
    """(code, message) of the StartQuery ``start`` sends; raises if the query is accepted."""
    try:
        answer = start()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query it must refuse: {answer!r}")


def _is_query_id(value) -> bool:
    """Whether ``value`` is a query id: 1 to 256 printable characters without spaces."""
    return isinstance(value, str) and re.fullmatch(r"[!-~]{1,256}", value) is not None


def _complete(logs, ctx, qid: str) -> list[dict]:
    """Rows of query ``qid`` once it completes."""
    cutoff = time.monotonic() + max(10.0, min(120.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] in _STOPPED:
            break
        assert time.monotonic() < cutoff, f"query {qid!r} still {got['status']!r}"
        time.sleep(1)
    assert got["status"] == "Complete", f"query ended {got['status']!r}"
    return [{c["field"]: c["value"] for c in row} for row in got["results"]]


def _listed(logs, group: str) -> dict[str, str]:
    """queryId -> queryString of every query DescribeQueries lists for ``group``."""
    found, token = {}, None
    while True:
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        found.update({q["queryId"]: q["queryString"] for q in page.get("queries", [])})
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """dedup takes bare field names: a function call or an `as` alias in its field list is refused
    with MalformedQueryException at that token and starts nothing, while dedup on the field runs.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Dedup.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-dedup-args-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="jobs")
    hosts = ["alpha", "beta", "alpha", "gamma", "beta", "alpha"]
    zero = (int(time.time()) - 600) * 1000
    logs.put_log_events(logGroupName=group, logStreamName="jobs", logEvents=[
        {"timestamp": zero + i * 1000, "message": json.dumps({"host": h, "seq": i})}
        for i, h in enumerate(hosts)
    ])
    lo, hi = zero // 1000 - 60, int(time.time()) + 60

    def start(text: str):
        return lambda: logs.start_query(logGroupName=group, startTime=lo, endTime=hi,
                                        queryString=text)

    legal = "fields host, seq | sort seq desc | dedup host"
    cutoff = time.monotonic() + max(10.0, min(180.0, (ctx.time_left() or 300.0) - 90.0))
    while True:
        control_id = start(legal)()["queryId"]
        assert _is_query_id(control_id), (
            f"control query id of type {type(control_id).__name__}, length {len(str(control_id))}"
        )
        kept = _complete(logs, ctx, control_id)
        if len(kept) == len(set(hosts)):
            break
        assert time.monotonic() < cutoff, f"dedup host returned {kept!r} before its deadline"
        time.sleep(2)
    newest = {h: str(max(i for i, x in enumerate(hosts) if x == h)) for h in hosts}
    assert {r["host"]: r["seq"] for r in kept} == newest, (
        f"dedup host kept {kept!r}; expected the newest seq per host {newest!r}"
    )
    limited_id = start(f"{legal} | limit 2")()["queryId"]
    assert _is_query_id(limited_id), (
        f"limited query id of type {type(limited_id).__name__}, length {len(str(limited_id))}"
    )
    limited = _complete(logs, ctx, limited_id)
    assert [r["host"] for r in limited] == ["alpha", "beta"], (
        f"dedup host | limit 2 returned {limited!r}, expected alpha then beta"
    )

    # Positions count from the start of the compiled query, which prefixes the text sent.
    listing_by = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 300.0) - 60.0))
    compiled = _listed(logs, group).get(control_id)
    while compiled is None and time.monotonic() < listing_by:  # the listing may lag the run
        time.sleep(1)
        compiled = _listed(logs, group).get(control_id)
    assert compiled is not None and legal in compiled, (
        f"DescribeQueries did not list the control query with its text: {compiled!r}"
    )
    offset = compiled.index(legal)

    refused = [("fields host | dedup tolower(host)", "("), ("fields host | dedup host as h", "as")]
    for text, token in refused:
        code, message = _refused(start(text))
        at = offset + text.rindex(token)
        head = f"unexpected symbol found {token} at line 1 and position {at}"
        envelope = f" (Service: AWSLogs; Status Code: 400; Error Code: {_CODE}; Request ID: "
        assert code == _CODE and message.startswith(head + envelope) and message.endswith(
            "; Proxy: null)"
        ), f"{text!r} was refused with {(code, message)!r}; expected {_CODE} with {head!r}"

    started = [q for q in _listed(logs, group).values() if q.endswith(tuple(t for t, _ in refused))]
    assert started == [], f"refused dedup queries were listed as started: {started!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
