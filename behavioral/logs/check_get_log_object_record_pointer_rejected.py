"""get-log-object-record-pointer-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-object-record-pointer-rejected"
GROUP = "record-pointers"
SERVICES = ["logs"]

_STREAM = "pointer-source"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _query_pointer(ctx, logs, group: str, start_s: int, end_s: int) -> str:
    """The @ptr of the one event in ``group``, re-querying until ingestion makes it visible."""
    deadline = time.monotonic() + min(240.0, (ctx.time_left() or 300.0) - 60.0)
    for _ in range(10):
        query_id = logs.start_query(
            logGroupName=group, startTime=start_s, endTime=end_s,
            queryString="fields @ptr, @message | limit 5",
        )["queryId"]
        while True:
            result = logs.get_query_results(queryId=query_id)
            if result["status"] not in ("Scheduled", "Running"):
                break
            assert time.monotonic() < deadline, f"query never finished: {result['status']!r}"
            time.sleep(1)
        assert result["status"] == "Complete", f"query ended {result['status']!r}, not Complete"
        rows = [{f["field"]: f["value"] for f in row} for row in result["results"]]
        if rows:
            assert len(rows) == 1, f"expected the one event written, the query returned {rows!r}"
            assert rows[0].get("@ptr"), f"the result row carries no @ptr: {rows[0]!r}"
            return rows[0]["@ptr"]
        assert time.monotonic() < deadline, "the written event never appeared in query results"
        time.sleep(2)
    raise AssertionError("the written event never appeared in ten queries")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A query's @ptr that GetLogRecord resolves is refused by GetLogObject as a malformed
    pointer, and still resolves afterwards.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-recptr-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=_STREAM)

    marker = ctx.unique_name("ptr-marker-")
    message = json.dumps({"marker": marker, "size": 3})
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName=_STREAM,
                        logEvents=[{"timestamp": now_ms, "message": message}])

    pointer = _query_pointer(ctx, logs, group, now_ms // 1000 - 300, now_ms // 1000 + 300)

    record = logs.get_log_record(logRecordPointer=pointer)["logRecord"]
    assert record.get("@message") == message, (
        f"GetLogRecord resolved the pointer to {record.get('@message')!r}, expected {message!r}"
    )
    assert record.get("marker") == marker, (
        f"the resolved record's parsed marker field is {record.get('marker')!r}, expected {marker!r}"
    )

    code, text = _refusal(lambda: logs.get_log_object(logObjectPointer=pointer))
    assert code == "InvalidParameterException", (
        f"GetLogObject on a log record pointer answered {code!r} ({text!r}), "
        f"expected InvalidParameterException"
    )
    assert text == "Invalid log object pointer format.", (
        f"GetLogObject on a log record pointer said {text!r}"
    )

    again = logs.get_log_record(logRecordPointer=pointer)["logRecord"]
    assert again.get("@message") == message, (
        f"after the refused GetLogObject the pointer resolved to {again.get('@message')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
