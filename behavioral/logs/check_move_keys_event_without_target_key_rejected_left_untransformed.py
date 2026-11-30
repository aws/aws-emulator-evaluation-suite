"""move-keys-event-without-target-key-rejected-left-untransformed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "move-keys-event-without-target-key-rejected-left-untransformed"
GROUP = "transformers"
SERVICES = ["logs"]

_STREAM = "ingest"
_CONFIG = [{"parseJSON": {}}, {"moveKeys": {"entries": [{"source": "user", "target": "ctx"}]}}]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _rows(logs, group: str, start_s: int, end_s: int, deadline: float) -> list[dict]:
    """One Logs Insights query over ``group``; each row as a field -> value dict."""
    qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                           queryString="fields @message, tag, user, ctx.user")["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            return [{c["field"]: c["value"] for c in row} for row in res["results"]]
        assert res["status"] in ("Scheduled", "Running"), f"query ended {res['status']!r}"
        assert time.monotonic() < deadline, f"query still {res['status']!r} at the deadline"
        time.sleep(2)


def _put(logs, group: str, messages: list[str]) -> int:
    now_ms = int(time.time() * 1000)
    resp = logs.put_log_events(
        logGroupName=group, logStreamName=_STREAM,
        logEvents=[{"timestamp": now_ms + i, "message": m} for i, m in enumerate(messages)],
    )
    assert not resp.get("rejectedLogEventsInfo"), f"PutLogEvents rejected events: {resp!r}"
    return now_ms


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """moveKeys needs its target key in the event: TestTransformer refuses an event without it, and on
    ingest such an event keeps only its raw message, while an event carrying the target is transformed.
    """
    logs = ctx.client("logs")
    with_target = json.dumps({"tag": "with", "ctx": {}, "user": "u1"})
    without_target = json.dumps({"tag": "without", "user": "u2"})

    dry = logs.test_transformer(transformerConfig=_CONFIG, logEventMessages=[with_target])
    moved = json.loads(dry["transformedLogs"][0]["transformedEventMessage"])
    assert moved == {"tag": "with", "ctx": {"user": "u1"}}, f"TestTransformer produced {moved!r}"
    code, message = _refusal(lambda: logs.test_transformer(
        transformerConfig=_CONFIG, logEventMessages=[without_target]))
    assert code == "InvalidParameterException", f"an event without the target gave {code!r}"
    assert message == "No corresponding field. Field Name: 'ctx', Processor: 'MoveKeysProcessor'", (
        f"refusal message was {message!r}"
    )

    group = ctx.unique_name("sim2real-behav-logsmknt-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=_STREAM)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_CONFIG)
    ctx.on_cleanup(_teardown(lambda: logs.delete_transformer(logGroupIdentifier=group),
                             "ResourceNotFoundException"))

    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)
    # A transformer applies to events ingested after it takes effect: write a warm-up event carrying
    # the target, wait for it to reach Logs Insights, and write another only if it was untransformed.
    active = False
    rounds = 0
    while not active and time.monotonic() < deadline:
        rounds += 1
        warm = json.dumps({"tag": f"warm-{rounds}", "ctx": {}, "user": "w"})
        at = _put(logs, group, [warm])
        wait_s = 2.0
        while time.monotonic() < deadline:
            mine = [r for r in _rows(logs, group, at // 1000 - 600, at // 1000 + 600, deadline)
                    if r.get("@message") == warm]
            if mine:
                # The transform moves `user` into `ctx`; an event ingested before it applies keeps `user`.
                active = mine[0].get("ctx.user") == "w" and "user" not in mine[0]
                break
            time.sleep(wait_s)
            wait_s = min(wait_s * 1.5, 8.0)
    assert active, "no event carrying the target key reached Logs Insights transformed"

    at = _put(logs, group, [with_target, without_target])
    seen: dict[str, dict] = {}
    wait_s = 2.0
    while True:
        for r in _rows(logs, group, at // 1000 - 600, at // 1000 + 600, deadline):
            if r.get("@message") in (with_target, without_target):
                seen[r["@message"]] = r
        if len(seen) == 2:
            break
        assert time.monotonic() < deadline, f"only {sorted(seen)!r} reached Logs Insights"
        time.sleep(wait_s)
        wait_s = min(wait_s * 1.5, 8.0)

    control = seen[with_target]
    assert control.get("ctx.user") == "u1" and "user" not in control, (
        f"the event carrying the target was not transformed on ingest: {control!r}"
    )
    bare = seen[without_target]
    assert sorted(k for k in bare if not k.startswith("@")) == [], (
        f"an event the transformer refuses must keep only its raw message, got fields {bare!r}"
    )
    raw = [e["message"] for e in logs.get_log_events(
        logGroupName=group, logStreamName=_STREAM, startFromHead=True)["events"]]
    assert raw[-2:] == [with_target, without_target], f"GetLogEvents returned {raw!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
