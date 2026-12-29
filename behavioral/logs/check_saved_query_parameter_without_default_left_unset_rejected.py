"""saved-query-parameter-without-default-left-unset-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "saved-query-parameter-without-default-left-unset-rejected"
GROUP = "insights-saved-queries"
SERVICES = ["logs"]

_STREAM = "svc"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _relayed(text: str, code: str, message: str) -> str:
    """``text`` inside the envelope the query backend wraps it in; only the backend's per-call
    request id varies, so it is read from ``message`` once it has the shape of one."""
    rid = message.rpartition("Request ID: ")[2].removesuffix("; Proxy: null)")
    rid = rid if re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", rid) else "<id>"
    return (f"{text} (Service: AWSLogs; Status Code: 400; Error Code: {code}; "
            f"Request ID: {rid}; Proxy: null)")


def _rows(logs, group: str, query: str, start_s: int, end_s: int, deadline: float) -> list[str]:
    """Run one Logs Insights query over ``group`` and return its ``marker`` column, sorted."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=query
    )["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            return sorted(c["value"] for row in res["results"] for c in row
                          if c["field"] == "marker")
        assert res["status"] in ("Scheduled", "Running"), (
            f"query {query!r} ended {res['status']!r}"
        )
        assert time.monotonic() < deadline, f"query {query!r} still {res['status']!r}"
        time.sleep(1.5)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartQuery refuses $Name() that leaves unset a parameter the saved query gives no default,
    with its exact message and no query started; the call supplying that value runs the query.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logsnd-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=_STREAM)
    now_ms = int(time.time() * 1000)
    put = logs.put_log_events(
        logGroupName=group, logStreamName=_STREAM,
        logEvents=[{"timestamp": now_ms, "message": json.dumps({"marker": "m-one", "kind": "a"})},
                   {"timestamp": now_ms + 1,
                    "message": json.dumps({"marker": "m-two", "kind": "b"})}],
    )
    assert not put.get("rejectedLogEventsInfo"), f"PutLogEvents rejected events: {put!r}"
    start_s, end_s = now_ms // 1000 - 300, now_ms // 1000 + 300

    saved = ctx.unique_name("sim2real_behav_nd_").replace("-", "_")
    qdef_id = logs.put_query_definition(
        name=saved, queryString="fields marker | filter kind = {{kind}}", queryLanguage="CWLI",
        parameters=[{"name": "kind", "description": "kind of record to keep"}],
    )["queryDefinitionId"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_query_definition(queryDefinitionId=qdef_id),
                             "ResourceNotFoundException"))

    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 60.0)))
    while True:
        everything = _rows(logs, group, "fields marker", start_s, end_s, deadline)
        if everything == ["m-one", "m-two"]:
            break
        assert time.monotonic() < deadline, f"only {everything!r} became queryable"
        time.sleep(2)

    code, message = _refusal(lambda: logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s, queryString=f"${saved}()"))
    expected = _relayed(f"Missing required argument(s) in parameterized query definition: {saved}",
                        "InvalidParameterException", message)
    assert (code, message) == ("InvalidParameterException", expected), (
        f"StartQuery leaving the parameter unset gave {(code, message)!r}"
    )

    recent = logs.describe_queries(logGroupName=group)["queries"]
    leaked = [q for q in recent if saved in q.get("queryString", "")]
    assert leaked == [], f"the refused $Name() call left a query behind: {leaked!r}"

    control = _rows(logs, group, f'${saved}(kind = "b")', start_s, end_s, deadline)
    assert control == ["m-two"], (
        f"the call supplying kind returned markers {control!r}, expected ['m-two']"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
