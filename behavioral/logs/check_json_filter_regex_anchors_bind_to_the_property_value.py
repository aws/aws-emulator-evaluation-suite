"""json-filter-regex-anchors-bind-to-the-property-value."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "json-filter-regex-anchors-bind-to-the-property-value"
GROUP = "environment-fidelity"
SERVICES = ["logs"]

_RETENTION_DAYS = 7


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A `%regex%` value in a JSON filter is matched against the selected property, so `^` and `$`
    anchor to `$.message` itself and not to the raw event line, which starts `{` and ends `}`.
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = _group(ctx, logs)
    sessions = _sessions(_base_ts())
    _seed(logs, group, sessions)
    every = [m for _, ev in sessions for _, m in ev]
    completed = sorted(m for m in every if m.startswith("{")
                       and json.loads(m)["message"].startswith("Invocation completed"))
    assert len(completed) == 2, "seed construction drifted"

    head = _poll(lambda: _filter(logs, group, "{ $.message = %^Invocation.completed% }"),
                 lambda h: len(h) >= 2, timeout_s=90.0,
                 description="the start-anchored regex selects the 2 completion records")
    assert sorted(m for _, _, m in head) == completed, (
        f"start-anchored regex on $.message returned {[m for _, _, m in head]!r}, expected {completed!r}"
    )

    tail = _filter(logs, group, "{ $.message = %[0-9][.][0-9]{3}s.$% }")
    assert sorted(m for _, _, m in tail) == completed, (
        f"end-anchored regex on $.message returned {[m for _, _, m in tail]!r}, expected {completed!r}; "
        f"the malformed-JSON record has the same duration form mid-message and must not match"
    )

    mid = _filter(logs, group, "{ $.message = %^completed% }")
    assert mid == [], (
        f"'^completed' matched {[m for _, _, m in mid]!r}; the word occurs only mid-message, so a "
        f"start anchor bound to the property value matches nothing"
    )
    other_field = _filter(logs, group, "{ $.logger = %Invocation% }")
    assert other_field == [], (
        f"a regex on $.logger matched {[m for _, _, m in other_field]!r}; the text lives in "
        f"$.message, so the regex must not see the rest of the record"
    )


def _ts_fmt(epoch_ms):
    return datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _rec(t, level, message, rid, sid):
    return json.dumps({"timestamp": _ts_fmt(t), "level": level, "message": message,
                       "logger": "bedrock_agentcore.app", "requestId": rid, "sessionId": sid})


def _sessions(base_ts):
    """Runtime sessions: two successful invocations, one import-time traceback and one
    malformed-JSON warning. Returns [(stream_name, [(timestamp_ms, message), ...]), ...]."""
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
    return out


def _group(ctx, logs):
    """The runtime log group, tagged, with a 7-day retention, deleted on cleanup."""
    name = f"/aws/bedrock-agentcore/runtimes/{ctx.unique_name('sim2real-agentrx-')}-DEFAULT"
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, name))
    logs.put_retention_policy(logGroupName=name, retentionInDays=_RETENTION_DAYS)
    return name


def _drop_group(logs, name):
    """Delete the group; a group already gone is fine, any other failure raises."""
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
    """Two hours ago: inside the retention window and the PutLogEvents acceptance window."""
    return int(time.time() * 1000) - 2 * 3600 * 1000


def _filter(logs, group, pattern):
    """FilterLogEvents, paginated: a page can be empty with a nextToken while later pages match."""
    out = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group, filterPattern=pattern):
        out.extend((e["logStreamName"], e["timestamp"], e["message"]) for e in page["events"])
    return sorted(out)


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate holds; raise naming the last observation on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
