"""get-query-results-unknown-query-id-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-query-results-unknown-query-id-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _finished(logs, query_id: str, budget_s: float = 120.0) -> dict:
    """GetQueryResults once the query leaves Scheduled/Running; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        resp = logs.get_query_results(queryId=query_id)
        if resp["status"] not in ("Scheduled", "Running"):
            return resp
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {resp['status']!r} after {budget_s}s")
        time.sleep(1)


def _rows(resp: dict) -> list[dict]:
    return [{f["field"]: f["value"] for f in row if f["field"] != "@ptr"} for row in resp["results"]]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetQueryResults for a well-formed query id that no StartQuery returned is refused with
    InvalidParameterException naming that id, while the id of a real query returns its rows.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_GetQueryResults.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-qid-")
    stream = "app"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    marker = uuid.uuid4().hex
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": now_ms - 5_000, "message": f"checkout {marker}"}],
    )

    # The Insights index fills asynchronously; re-run until the planted event is scanned.
    deadline = time.monotonic() + 240
    while True:
        qid = logs.start_query(
            logGroupNames=[group],
            startTime=now_ms // 1000 - 600,
            endTime=now_ms // 1000 + 600,
            queryString=f"fields @message | filter @message like '{marker}'",
        )["queryId"]
        assert _UUID.fullmatch(qid), f"StartQuery returned a query id of shape {len(qid)} chars, not a UUID"
        done = _finished(logs, qid)
        assert done["status"] == "Complete", f"control query ended {done['status']!r}"
        if done["results"]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"control query found nothing in 240s: {done['statistics']!r}")
        time.sleep(2)
    assert _rows(done) == [{"@message": f"checkout {marker}"}], f"control rows were {_rows(done)!r}"

    unknown = str(uuid.uuid4())
    assert _UUID.fullmatch(unknown) and unknown != qid, "the unknown id must share the real id's UUID shape"
    code, message = _refusal(lambda: logs.get_query_results(queryId=unknown))
    assert (code, message) == ("InvalidParameterException", f"The provided queryId = {unknown} is invalid "), (
        f"an unknown query id gave {(code, message)!r}"
    )

    # The real id still answers with the same rows after the refusal.
    again = logs.get_query_results(queryId=qid)
    assert again["status"] == "Complete" and _rows(again) == _rows(done), (
        f"re-reading the real query returned {again['status']!r} {_rows(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
