"""insights-source-unknown-log-groups-keyword-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-source-unknown-log-groups-keyword-rejected"
GROUP = "insights-query"
SERVICES = ["logs"]

_STOPPED = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}
_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is already gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _results(logs, request: dict, *, budget_s: float = 90.0) -> list[dict]:
    """Rows of a finished query; it must finish Complete."""
    qid = logs.start_query(**request)["queryId"]
    cutoff = time.monotonic() + budget_s
    while True:
        state = logs.get_query_results(queryId=qid)
        if state["status"] in _STOPPED:
            assert state["status"] == "Complete", f"{request['queryString']!r} gave {state!r}"
            return [{c["field"]: c["value"] for c in row} for row in state["results"]]
        assert time.monotonic() < cutoff, f"{request['queryString']!r} at {state['status']!r}"
        time.sleep(1.5)


def _turned_away(logs, request: dict):
    """The (code, message, request id) StartQuery refused with; a started query fails the check."""
    try:
        running = logs.start_query(**request)
    except ClientError as exc:
        words = exc.response["Error"].get("Message", "")
        # The request id inside the message is the service's own, not the response header's.
        found = re.search(r"Request ID: ([\w-]+)", words)
        assert found, f"the refusal quotes no request id: {words!r}"
        assert _ID_SHAPE.fullmatch(found.group(1)), f"the quoted request id is no uuid: {words!r}"
        return exc.response["Error"]["Code"], words, found.group(1)
    logs.stop_query(queryId=running["queryId"])
    raise AssertionError(f"StartQuery ran {request['queryString']!r}: {running!r}")


def _group_query_strings(logs, group: str) -> list[str]:
    """Query strings DescribeQueries returns that name ``group``, across pages.

    A query selecting its groups through SOURCE is not listed under a logGroupName filter.
    """
    strings, args = [], {"maxResults": 1000}
    while True:
        page = logs.describe_queries(**args)
        strings.extend(text for text in (q.get("queryString", "") for q in page.get("queries", []))
                       if group in text)
        token = page.get("nextToken")
        if not token:
            return strings
        args = {"maxResults": 1000, "nextToken": token}


def _strings_with(logs, group: str, fragment: str) -> list[str]:
    """Poll the group's query strings until one holds ``fragment``; raise when the wait runs out."""
    nap = 1.0
    for _ in range(10):
        strings = _group_query_strings(logs, group)
        if any(fragment in text for text in strings):
            return strings
        time.sleep(nap)
        nap = min(nap * 1.5, 4.0)
    raise AssertionError(f"no DescribeQueries entry for the group holds {fragment!r}: {strings!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SOURCE logGroups() accepts only its documented keywords: an unknown `prefix:` is refused at
    StartQuery at that token's position, while `namePrefix:` selects the group and counts its events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Source.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-srckw-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda name=group: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="hits")

    lines = [{"path": p} for p in ("/a", "/b", "/c", "/d", "/e")]
    begin_ms = int(time.time() * 1000) - 70_000
    logs.put_log_events(logGroupName=group, logStreamName="hits", logEvents=[
        {"timestamp": begin_ms + i * 900, "message": json.dumps(line)}
        for i, line in enumerate(lines)])
    window = {"startTime": begin_ms // 1000 - 30, "endTime": begin_ms // 1000 + 230}

    # The unique group name is its own prefix, so SOURCE selects this group alone. A new group
    # joins SOURCE selection after a delay, answered until then as no log groups found.
    accepted = f"SOURCE logGroups(namePrefix: ['{group}']) | stats count(*) as hits"
    full = [{"hits": str(len(lines))}]
    tally = None
    for _ in range(20):
        try:
            tally = _results(logs, {**window, "queryString": accepted})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            tally = exc.response["Error"].get("Message", "")
        if tally == full:
            break
        time.sleep(2.0)
    assert tally == full, f"{accepted!r} never counted {full!r}; last answer {tally!r}"

    unknown = f"SOURCE logGroups(prefix: ['{group}']) | stats count(*) as hits"
    code, message, request_id = _turned_away(logs, {**window, "queryString": unknown})
    where = unknown.index("prefix")
    detail = ("Invalid syntax while using query definition snippets: unexpected symbol found "
              f"prefix at line 1 and position {where}")
    expected = (f"{detail} (Service: AWSLogs; Status Code: 400; Error Code: "
                f"MalformedQueryException; Request ID: {request_id}; Proxy: null)")
    assert (code, message) == ("MalformedQueryException", expected), (
        f"{unknown!r} answered {code!r} {message!r}; expected {expected!r}")

    listed = _strings_with(logs, group, accepted)
    assert not any(unknown in text for text in listed), (
        f"the refused query is listed by DescribeQueries: {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
