"""insights-source-sixth-name-prefix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-source-sixth-name-prefix-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_STOPPED = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}


def _service_text(detail: str, received: str) -> str:
    """``detail`` with the suffix the service appends; only the request id is taken from ``received``."""
    idx = received.rfind("Request ID: ")
    rid = received[idx + 12:idx + 48] if idx >= 0 else "<not present>"
    return (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _start_fails(logs, **request):
    """(code, message) of a refused StartQuery; a started query is stopped and the check fails."""
    try:
        began = logs.start_query(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    logs.stop_query(queryId=began["queryId"])
    raise AssertionError(f"StartQuery ran {request['queryString']!r}: {began!r}")


def _poll(logs, qid, text, *, budget_s=90.0):
    """Rows of query ``qid`` once it completes."""
    until = time.monotonic() + budget_s
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] in _STOPPED:
            assert out["status"] == "Complete", f"{text!r} ended {out!r}"
            return [{c["field"]: c["value"] for c in row} for row in out["results"]]
        assert time.monotonic() < until, f"{text!r} still {out['status']!r}"
        time.sleep(1.5)


def _all_query_strings(logs):
    """Every query string DescribeQueries returns for the Region, page by page."""
    texts, kw = [], {}
    while True:
        page = logs.describe_queries(**kw)
        texts.extend(q.get("queryString", "") for q in page.get("queries", []))
        if not page.get("nextToken"):
            return texts
        kw = {"nextToken": page["nextToken"]}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SOURCE logGroups() takes at most five namePrefix values: six are refused at StartQuery,
    while five, one naming the check's group, select that group and count its events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Source.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-srcprefix-")
    stream = "audit"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _drop(name=group):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    stamp = int(time.time() * 1000) - 100_000
    actions = ["login", "logout", "login", "rotate"]
    logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": stamp + i * 1500, "message": json.dumps({"action": a})}
        for i, a in enumerate(actions)
    ])
    span = {"startTime": stamp // 1000 - 30, "endTime": stamp // 1000 + 240}

    # Prefixes longer than the group name match no log group, so only the group is selected.
    spare = [f"{group}-unused{i}" for i in range(1, 6)]
    five = [group] + spare[:4]
    six = [group] + spare

    def _source(prefixes):
        listed = ", ".join(f"'{p}'" for p in prefixes)
        return f"SOURCE logGroups(namePrefix: [{listed}]) | stats count(*) as hits"

    at_limit = _source(five)
    # A new group and its events reach SOURCE selection eventually: until then the query finds
    # no log group, or counts fewer events.
    rows = None
    pause, deadline = 2.0, time.monotonic() + 120
    while True:
        try:
            qid = logs.start_query(**span, queryString=at_limit)["queryId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
        else:
            rows = _poll(logs, qid, at_limit)
            if rows == [{"hits": str(len(actions))}]:
                break
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert rows == [{"hits": str(len(actions))}], f"five prefixes selected {rows!r}"

    past_limit = _source(six)
    code, message = _start_fails(logs, **span, queryString=past_limit)
    expected = _service_text("Compile Error - Compilation Failed: Only up to 5 namePrefixes are allowed",
                             message)
    assert (code, message) == ("MalformedQueryException", expected), (
        f"six namePrefix values answered {code!r} {message!r}")

    # Only the accepted query was registered: none names the sixth prefix.
    texts = _all_query_strings(logs)
    assert any(spare[3] in t for t in texts), "the accepted SOURCE query is not listed"
    assert not any(spare[4] in t for t in texts), (
        f"a query naming the sixth prefix was registered: {[t for t in texts if spare[4] in t]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
