"""agentcore-runtime-group-reset-reseed-converges."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentcore-runtime-group-reset-reseed-converges"
GROUP = "environment-fidelity"
SERVICES = ["logs"]

_RETENTION_DAYS = 7


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deleting every runtime stream and re-seeding five sessions converges over two rounds: each
    leaves exactly its five streams and 16 events, and GetLogEvents on a deleted stream is
    ResourceNotFoundException."""
    logs = ctx.client("logs")
    g = _groups(ctx, logs)
    group = g["runtime"]
    rounds = []
    for _ in range(2):
        for stream in _stream_names(logs, group):
            logs.delete_log_stream(logGroupName=group, logStreamName=stream)
        sessions = _sessions(_base_ts())
        _seed(logs, group, sessions)
        want = sorted(s for s, _ in sessions)
        got = _poll(lambda: _stream_names(logs, group), lambda n, w=want: n == w, timeout_s=60.0,
                    description="the runtime group lists exactly this round's 5 streams")
        seeded = sum(len(ev) for _, ev in sessions)
        total = _poll(lambda n=got: sum(len(_stream_events(logs, group, s)) for s in n),
                      lambda t, w=seeded: t >= w, timeout_s=60.0,
                      description=f"{seeded} events readable across this round's streams")
        rounds.append((want, total))

    (first, n1), (second, n2) = rounds
    assert n1 == n2 == 16, f"event totals per round: {n1!r}, {n2!r}; expected 16 both times"
    assert not set(first) & set(second), "round two still lists round one's streams"
    got = _error(lambda: logs.get_log_events(logGroupName=group, logStreamName=first[0]))
    expected = ("ResourceNotFoundException", "The specified log stream does not exist.")
    assert got == expected, f"GetLogEvents on a deleted stream returned {got!r}, expected {expected!r}"


def _ts_fmt(epoch_ms):
    return datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _rec(t, level, message, rid, sid):
    return json.dumps({"timestamp": _ts_fmt(t), "level": level, "message": message,
                       "logger": "bedrock_agentcore.app", "requestId": rid, "sessionId": sid})


def _sessions(base_ts):
    """The five runtime sessions the scenario's pre_invoke seeds, event bodies copied verbatim:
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
