"""get-log-record-cut-short-pointer-not-found-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-record-cut-short-pointer-not-found-rejected"
GROUP = "record-pointer"
SERVICES = ["logs"]

# The refusal quotes the id of the lookup behind it, which differs per call.
_EXPIRED = (
    "Provided record pointer has expired. Please retry the request using new query. "
    "(Service: AWSLogs; Status Code: 400; Error Code: ResourceNotFoundException; "
    "Request ID: {lookup_id}; Proxy: null)"
)
_LOOKUP_ID = re.compile(r"Request ID: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12});")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises, quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _pointer_for(ctx, logs, group: str, marker: str, start_s: int) -> str:
    """The @ptr Insights returns for the one event carrying ``marker``, re-querying until it shows."""
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 60.0)))
    query = f"fields @ptr, @message | filter @message like '{marker}' | limit 5"
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=start_s,
                               endTime=int(time.time()) + 60, queryString=query)["queryId"]
        while True:
            out = logs.get_query_results(queryId=qid)
            if out["status"] not in ("Scheduled", "Running"):
                break
            assert time.monotonic() < deadline, f"the query stayed {out['status']!r} past its budget"
            time.sleep(1)
        assert out["status"] == "Complete", f"the query ended {out['status']!r}, not 'Complete'"
        ptrs = [f["value"] for row in out["results"] for f in row if f["field"] == "@ptr"]
        if ptrs:
            assert len(ptrs) == 1, f"one event was written but the query matched {len(ptrs)}"
            return ptrs[0]
        assert time.monotonic() < deadline, "the written event never appeared in query results"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetLogRecord refuses a query's @ptr cut short by four characters with ResourceNotFoundException
    (the record it names does not exist), while the intact pointer resolves before and after.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-ptr-")
    stream = "orders"
    start_s = int(time.time()) - 60

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    marker = ctx.unique_name("order-")
    message = f"{marker} accepted"
    put = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": int(time.time() * 1000), "message": message}])
    assert "rejectedLogEventsInfo" not in put, f"the event was rejected: {put!r}"

    ptr = _pointer_for(ctx, logs, group, marker, start_s)
    size = len(ptr) if isinstance(ptr, str) else None
    assert isinstance(ptr, str) and 16 <= len(ptr) <= 512 and not any(c.isspace() for c in ptr), (
        f"the query's @ptr is a {type(ptr).__name__} of length {size}, expected one token of 16 to 512 characters"
    )
    record = logs.get_log_record(logRecordPointer=ptr)["logRecord"]
    assert record.get("@log") == f"{ctx.account}:{group}", "the intact pointer resolved to a record of another log group"
    assert record.get("@message") == message, f"the intact pointer resolved to {record!r}"
    assert record.get("@logStream") == stream, f"the record names stream {record.get('@logStream')!r}"

    code, text = _refusal(lambda: logs.get_log_record(logRecordPointer=ptr[:-4]))
    found = _LOOKUP_ID.search(text)
    assert found, f"the refusal message carries no lookup id: {text!r}"
    got = (code, text)
    want = ("ResourceNotFoundException", _EXPIRED.format(lookup_id=found.group(1)))
    assert got == want, f"the cut-short pointer was refused with {got!r}, expected {want!r}"

    again = logs.get_log_record(logRecordPointer=ptr)["logRecord"]
    assert again.get("@message") == message, (
        f"after the refusal the intact pointer resolves to {again.get('@message')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
