"""agentcore-vended-group-drops-event-older-than-retention."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentcore-vended-group-drops-event-older-than-retention"
GROUP = "environment-fidelity"
SERVICES = ["logs"]

_RETENTION_DAYS = 7


@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """In a vended group with the environment's 7-day retention, one PutLogEvents batch that also
    spans the 14-day floor and 2-hour future ceiling reports all three rejections by their own
    index in a single response, and only the in-window event is ever stored.
    """
    logs = ctx.client("logs")
    group = _vended_group(ctx, logs)
    stream = "sim2real-retention-probe"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now = int(time.time() * 1000)
    day, hour = 86400_000, 3600_000
    boundary = _RETENTION_DAYS * day
    too_old_ts = now - 20 * day
    expired_ts = now - boundary - hour
    kept_ts = now - boundary + hour
    too_new_ts = now + 3 * hour

    resp = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": too_old_ts, "message": "sim2real too old"},
        {"timestamp": expired_ts, "message": "sim2real expired"},
        {"timestamp": kept_ts, "message": "sim2real kept"},
        {"timestamp": too_new_ts, "message": "sim2real too new"}])
    info = resp.get("rejectedLogEventsInfo")
    assert info == {
        "tooOldLogEventEndIndex": 1,
        "expiredLogEventEndIndex": 2,
        "tooNewLogEventStartIndex": 3,
    }, f"floor+retention+ceiling batch: {resp!r}"

    fresh_ts = now
    accepted = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[
        {"timestamp": fresh_ts, "message": "sim2real fresh"}])
    assert "rejectedLogEventsInfo" not in accepted, (
        f"positive control: a lone in-window event must be accepted outright, got {accepted!r}")

    got = _poll(lambda: _stream_events(logs, group, stream), lambda e: len(e) >= 2,
                timeout_s=240.0, interval_s=3.0, description="the two in-window events are stored")
    assert got == [(kept_ts, "sim2real kept"), (fresh_ts, "sim2real fresh")], (
        f"stream holds {got!r}; only the two in-window events belong")


def _vended_group(ctx, logs):
    """The AgentCore-vended APPLICATION_LOGS group, with the environment's 7-day retention."""
    name = (f"/aws/vendedlogs/bedrock-agentcore/runtime/APPLICATION_LOGS/"
            f"{ctx.unique_name('sim2real-agentmcp-')}")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, name))
    logs.put_retention_policy(logGroupName=name, retentionInDays=_RETENTION_DAYS)
    return name


def _drop_group(logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
