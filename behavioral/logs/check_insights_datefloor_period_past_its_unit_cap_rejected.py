"""insights-datefloor-period-past-its-unit-cap-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-datefloor-period-past-its-unit-cap-rejected"
GROUP = "insights"
SERVICES = ["logs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_RID = re.compile(r".* \(Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
                  r"Request ID: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}); "
                  r"Proxy: null\)", re.S)
# (unit, its cap, seconds per unit): a period of cap units is legal and cap + 1 is refused.
_UNITS = (("s", 60, 1), ("m", 60, 60))
# AWS's refusal renders the @ of @timestamp as the code point U+FDEF.
_FIELD_IN_MESSAGE = "\ufdeftimestamp"


def _drop_group(logs, name):
    """Delete the log group; only its own not-found answer means it is already gone."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_s(ctx, ceiling):
    """A wait bounded by ``ceiling`` and by what the runner still leaves this check."""
    left = ctx.time_left()
    return ceiling if left is None else max(15.0, min(ceiling, left - 30.0))


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartQuery accepted a query AWS refuses and answered {answer!r}")


def _framed(statement, message):
    """``statement`` in the service's refusal framing; only its request id is read from message."""
    found = _RID.fullmatch(message or "")
    rid = found.group(1) if found else "<no request id>"
    return (f"{statement} (Service: AWSLogs; Status Code: 400; Error Code: MalformedQueryException; "
            f"Request ID: {rid}; Proxy: null)")


def _finished(logs, ctx, group, start, end, text):
    """Query id and rows (field -> value, no @ptr) of ``text`` once its query has finished."""
    qid = logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=text)["queryId"]
    assert _UUID.fullmatch(qid or ""), f"StartQuery gave a query id of length {len(qid or '')}, not a UUID"
    stop = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} was still {out['status']!r} when the wait ended")
        time.sleep(1)
    assert out["status"] == "Complete", f"{text!r} finished {out['status']!r}, not 'Complete'"
    return qid, [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in out["results"]]


def _query_ids(logs, group):
    """Every query id DescribeQueries reports for ``group``, over all pages."""
    ids, token = set(), None
    for _ in range(20):
        page = logs.describe_queries(logGroupName=group, **({"nextToken": token} if token else {}))
        ids.update(q["queryId"] for q in page.get("queries", []))
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("DescribeQueries kept returning a nextToken after 20 pages")


def _floor_text(ms, period_s):
    """The Insights rendering of ``ms`` truncated to a multiple of ``period_s`` seconds, in UTC."""
    floored = (ms // (period_s * 1000)) * period_s
    return datetime.datetime.fromtimestamp(floored, datetime.timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S.000")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """datefloor() caps a period at 60 for s and m: 60s and 60m floor an event's timestamp to the
    minute and the hour, while 61s and 61m are refused as compile errors and start no query.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ins-dfcap-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="ticks")

    stamp = int(time.time() * 1000) - 20_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="ticks",
        logEvents=[{"timestamp": stamp, "message": json.dumps({"k": "tick"})}],
    )
    assert not put.get("rejectedLogEventsInfo"), f"event was rejected: {put['rejectedLogEventsInfo']!r}"
    start, end = stamp // 1000 - 600, int(time.time()) + 600

    for unit, cap, _ in _UNITS:
        text = f"fields k, datefloor(@timestamp, {cap + 1}{unit}) as floored"
        code, message = _refusal(lambda q=text: logs.start_query(
            logGroupName=group, startTime=start, endTime=end, queryString=q))
        want = _framed(
            f"Compile Error - Invalid bin({_FIELD_IN_MESSAGE}, {cap + 1}{unit}): value exceeds the "
            f"maximum for {unit} ({cap}). Use a larger time unit to express this duration.",
            message,
        )
        assert (code, message) == ("MalformedQueryException", want), (
            f"{text!r}: expected {('MalformedQueryException', want)!r}, got {(code, message)!r}"
        )

    # The at-cap periods, the legal neighbours, re-run until the event has been ingested.
    at_cap = ", ".join(f"datefloor(@timestamp, {cap}{unit}) as f_{unit}" for unit, cap, _ in _UNITS)
    text = f"fields k, {at_cap}"
    accepted = set()
    stop = time.monotonic() + _wait_s(ctx, 180.0)
    for attempt in range(15):
        qid, rows = _finished(logs, ctx, group, start, end, text)
        accepted.add(qid)
        if rows:
            break
        if attempt == 14 or time.monotonic() > stop:
            raise AssertionError(f"{text!r} returned no row for the event")
        time.sleep(2)
    assert len(rows) == 1, f"{text!r} returned {len(rows)} rows for one event: {rows!r}"
    got = {unit: rows[0].get(f"f_{unit}") for unit, _, _ in _UNITS}
    want = {unit: _floor_text(stamp, cap * per) for unit, cap, per in _UNITS}
    assert got == want, f"{text!r} floored the event to {got!r}; expected {want!r}"

    # The refused texts never became queries: the group lists exactly the accepted runs.
    stop = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        listed = _query_ids(logs, group)
        if accepted <= listed or time.monotonic() > stop:
            break
        time.sleep(2)
    assert listed == accepted, (
        f"DescribeQueries lists {len(listed)} queries for the group; {len(accepted)} were accepted, "
        f"{len(listed - accepted)} unknown and {len(accepted - listed)} missing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
