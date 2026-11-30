"""agentcore-runtime-seed-unordered-batch-rejected."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentcore-runtime-seed-unordered-batch-rejected"
GROUP = "environment-fidelity"
SERVICES = ["logs"]

_RETENTION_DAYS = 7


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutLogEvents batch not in chronological order is rejected with exactly InvalidParameterException
    and the documented message, storing nothing; the same events sorted, and a batch where two events
    tie on one timestamp -- order permits ties -- are both accepted and read back whole.
    """
    logs = ctx.client("logs")
    g = _groups(ctx, logs)
    group = g["runtime"]
    stream, events = _sessions(_base_ts())[2]
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    backwards = [{"timestamp": ts, "message": m} for ts, m in reversed(events)]

    got_error = _error(lambda: logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=backwards))
    assert got_error == (
        "InvalidParameterException",
        "Log events in a single PutLogEvents request must be in chronological order.",
    ), f"unordered batch returned {got_error!r}"
    assert _stream_events(logs, group, stream) == [], "the refused batch stored events"

    resp = logs.put_log_events(logGroupName=group, logStreamName=stream,
                               logEvents=sorted(backwards, key=lambda e: e["timestamp"]))
    assert "rejectedLogEventsInfo" not in resp, f"control batch partially rejected: {resp!r}"
    got = _poll(lambda: _stream_events(logs, group, stream), lambda e: len(e) >= 4,
                description="control: 4 events stored")
    assert got == events, f"control read back {got!r}"

    # A tie is still chronological order: the seeder cannot guarantee two events it batches
    # together never land on the same millisecond, and a target rejecting that breaks it.
    tie_stream = ctx.unique_name("sim2real-agentmcp-tie-")
    logs.create_log_stream(logGroupName=group, logStreamName=tie_stream)
    t0 = events[0][0]
    tied = [{"timestamp": t0, "message": "tie-a"}, {"timestamp": t0, "message": "tie-b"},
            {"timestamp": t0 + 1, "message": "tie-after"}]
    tie_resp = logs.put_log_events(logGroupName=group, logStreamName=tie_stream, logEvents=tied)
    assert "rejectedLogEventsInfo" not in tie_resp, f"tied-timestamp batch rejected: {tie_resp!r}"
    tie_got = _poll(lambda: _stream_events(logs, group, tie_stream), lambda e: len(e) >= 3,
                    description="tie: 3 events stored")
    assert sorted(tie_got) == [(t0, "tie-a"), (t0, "tie-b"), (t0 + 1, "tie-after")], \
        f"tie read back {tie_got!r}"


def _ts_fmt(epoch_ms):
    return datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _rec(t, level, message, rid, sid):
    return json.dumps({"timestamp": _ts_fmt(t), "level": level, "message": message,
                       "logger": "bedrock_agentcore.app", "requestId": rid, "sessionId": sid})


def _sessions(base_ts):
    """The five runtime sessions the check seeds, with their exact event bodies:
    two successful invocations, two import-time tracebacks and one malformed-JSON warning.
    Returns [(stream_name, [(timestamp_ms, message), ...]), ...] in seeding order."""
    day = datetime.fromtimestamp(base_ts / 1000, tz=timezone.utc).strftime("%Y/%m/%d")
    out = []
    sid, rid, t = str(uuid.uuid4()), str(uuid.uuid4()), base_ts
    out.append((f"{day}/[runtime-logs-{sid}]{uuid.uuid4()}", [
        (t, "WARNING:  Invalid HTTP request received."),
        (t + 1800, _rec(t + 1800, "INFO", "Processing invocation request", rid, sid)),
        (t + 3500, _rec(t + 3500, "INFO", "Invocation completed successfully (1.700s)", rid, sid))]))
    sid, rid, t = str(uuid.uuid4()), str(uuid.uuid4()), base_ts + 30000
    out.append((f"{day}/[runtime-logs-{sid}]{uuid.uuid4()}", [
        (t, "WARNING:  Invalid HTTP request received."),
        (t + 2100, _rec(t + 2100, "INFO", "Processing invocation request", rid, sid)),
        (t + 4800, _rec(t + 4800, "INFO", "Invocation completed successfully (2.700s)", rid, sid))]))
    sid, t = str(uuid.uuid4()), base_ts + 120000
    out.append((f"{day}/[runtime-logs-mcp-test-{sid}]{uuid.uuid4()}", [
        (t, "Traceback (most recent call last):"),
        (t + 1, '  File "/var/task/main.py", line 4, in <module>'),
        (t + 2, "    import aiohttp"),
        (t + 3, "ModuleNotFoundError: No module named 'aiohttp'")]))
    sid, rid, t = str(uuid.uuid4()), str(uuid.uuid4()), base_ts + 180000
    out.append((f"{day}/[runtime-logs-{sid}]{uuid.uuid4()}", [
        (t, "WARNING:  Invalid HTTP request received."),
        (t + 1, _rec(t + 1, "WARNING",
                     "Invalid JSON in request (0.000s): Expecting value: line 1 column 1 (char 0)", rid, sid))]))
    sid, t = str(uuid.uuid4()), base_ts + 300000
    out.append((f"{day}/[runtime-logs-test-{sid}]{uuid.uuid4()}", [
        (t, "Traceback (most recent call last):"),
        (t + 1, '  File "/var/task/main.py", line 3, in <module>'),
        (t + 2, "    import requests"),
        (t + 3, "ModuleNotFoundError: No module named 'requests'")]))
    return out


def _groups(ctx, logs):
    """The three log groups the task names, minted under one token: the runtime group, and the
    APPLICATION_LOGS / USAGE_LOGS vended groups, each with the 7-day retention pre_invoke sets."""
    tok = ctx.unique_name("sim2real-agentmcp-")
    names = {
        "runtime": f"/aws/bedrock-agentcore/runtimes/{tok}-DEFAULT",
        "application": f"/aws/vendedlogs/bedrock-agentcore/runtime/APPLICATION_LOGS/{tok}",
        "usage": f"/aws/vendedlogs/bedrock-agentcore/runtime/USAGE_LOGS/{tok}",
    }
    for name in names.values():
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda n=name: _drop_group(logs, n))
        logs.put_retention_policy(logGroupName=name, retentionInDays=_RETENTION_DAYS)
    names["token"] = tok
    return names


def _drop_group(logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _seed(logs, group, sessions):
    for stream, events in sessions:
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        logs.put_log_events(logGroupName=group, logStreamName=stream,
                            logEvents=[{"timestamp": ts, "message": m} for ts, m in events])


def _base_ts():
    """Two hours ago, as pre_invoke seeds: inside the 7-day retention, outside 'now'."""
    return int(time.time() * 1000) - 2 * 3600 * 1000


def _stream_names(logs, group):
    names = []
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        names.extend(s["logStreamName"] for s in page.get("logStreams", []))
    return sorted(names)


def _stream_events(logs, group, stream):
    """GetLogEvents from the head, following nextForwardToken until it stops moving."""
    out, token = [], None
    while True:
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        resp = logs.get_log_events(**kw)
        out.extend((e["timestamp"], e["message"]) for e in resp["events"])
        if resp.get("nextForwardToken") in (None, token):
            return out
        token = resp["nextForwardToken"]


def _filter(logs, group, pattern):
    """FilterLogEvents, PAGINATED: a page can come back empty with a nextToken while later pages
    hold the match, so one call is not the answer."""
    out = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group, filterPattern=pattern):
        out.extend((e["logStreamName"], e["timestamp"], e["message"]) for e in page.get("events", []))
    return sorted(out)


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


def _error(fn):
    """The AWS (code, message) fn() raises; an unexpected SUCCESS fails loudly instead of returning."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be rejected, it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
