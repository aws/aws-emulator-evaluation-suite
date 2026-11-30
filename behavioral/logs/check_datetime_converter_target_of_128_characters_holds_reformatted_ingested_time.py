"""datetime-converter-target-of-128-characters-holds-reformatted-ingested-time."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "datetime-converter-target-of-128-characters-holds-reformatted-ingested-time"
GROUP = "transformers"
SERVICES = ["logs"]

_TARGET = "utc_slot_" + "z" * 119
_SOURCE = "seen_at"
# Tokyo is UTC+9 all year, so the second value lands on the previous (leap) day in UTC.
_EVENTS = {
    "alpha": ("2024-01-15 09:30:00", "15/01/2024 00:30"),
    "bravo": ("2024-03-01 05:00:00", "29/02/2024 20:00"),
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, probe, done, what, *, floor_s=20.0, step_s=2.0):
    """Poll ``probe`` until ``done`` holds, inside the check's remaining time."""
    deadline = time.monotonic() + max(floor_s, _time_left(ctx) - 60.0)
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold; last read {last!r}")
        time.sleep(step_s)


def _records_by_tag(ctx, logs, group, start_s, end_s, wanted):
    """Run one Logs Insights query for the ``wanted`` tags, keyed by tag, as Insights returns them."""
    qid = logs.start_query(
        logGroupName=group,
        startTime=start_s,
        endTime=end_s,
        queryString="fields tag, @message, %s, `%s` | filter tag in [%s] | limit 20"
        % (_SOURCE, _TARGET, ", ".join(f'"{t}"' for t in sorted(wanted))),
    )["queryId"]
    res = _wait(
        ctx,
        lambda: logs.get_query_results(queryId=qid),
        lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
        f"query {qid} reaching a final status",
        step_s=1.0,
    )
    assert res["status"] == "Complete", f"Insights query ended {res['status']!r}"
    out = {}
    for row in res["results"]:
        record = {f["field"]: f["value"] for f in row}
        out[record.get("tag")] = record
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dateTimeConverter whose target key is the 128-character maximum writes each ingested
    time, shifted from Asia/Tokyo to UTC in the requested format, under that exact key.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Processors.html
    """
    assert len(_TARGET) == 128
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-dtc128-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": "dtc128"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="feed")

    config = [
        {"parseJSON": {}},
        {"dateTimeConverter": {
            "source": _SOURCE,
            "target": _TARGET,
            "matchPatterns": ["yyyy-MM-dd HH:mm:ss"],
            "sourceTimezone": "Asia/Tokyo",
            "targetTimezone": "UTC",
            "targetFormat": "dd/MM/yyyy HH:mm",
        }},
    ]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=config)
    ctx.on_cleanup(_teardown(lambda: logs.delete_transformer(logGroupIdentifier=group),
                             "ResourceNotFoundException"))
    stored = _wait(
        ctx,
        lambda: logs.get_transformer(logGroupIdentifier=group).get("transformerConfig", []),
        lambda cfg: len(cfg) == 2,
        "GetTransformer returning the two-processor chain",
    )
    assert stored[1]["dateTimeConverter"]["target"] == _TARGET, (
        f"stored target key is {stored[1]['dateTimeConverter']['target']!r}"
    )

    # A transformer applies to events ingested once it is active; events sent earlier stay raw,
    # so each round sends a fresh pair until a pair comes back transformed.
    start_s = int(time.time()) - 300
    deadline = time.monotonic() + max(60.0, _time_left(ctx) - 90.0)
    transformed = None
    for rnd in range(6):
        now_ms = int(time.time() * 1000)
        tags_now = {f"{tag}-{rnd}": pair for tag, pair in _EVENTS.items()}
        resp = logs.put_log_events(
            logGroupName=group,
            logStreamName="feed",
            logEvents=[
                {"timestamp": now_ms + i, "message": json.dumps({"tag": t, _SOURCE: raw})}
                for i, (t, (raw, _)) in enumerate(tags_now.items())
            ],
        )
        assert not resp.get("rejectedLogEventsInfo"), f"events were rejected: {resp!r}"
        records = _wait(
            ctx,
            lambda t=tuple(tags_now): _records_by_tag(ctx, logs, group, start_s, int(time.time()) + 300, t),
            lambda recs, want=set(tags_now): want <= set(recs),
            f"round {rnd} events visible to Logs Insights",
            step_s=3.0,
        )
        for t, (raw, want) in tags_now.items():
            rec = records[t]
            assert json.loads(rec["@message"]) == {"tag": t, _SOURCE: raw}, (
                f"event {t}: stored raw message changed to {rec['@message']!r}"
            )
            if _TARGET in rec:
                assert rec[_TARGET] == want, (
                    f"event {t}: target key holds {rec[_TARGET]!r}, expected {want!r}"
                )
        if all(_TARGET in records[t] for t in tags_now):
            transformed = {t: records[t] for t in tags_now}
            break
        if time.monotonic() > deadline:
            break
        time.sleep(min(2.0 * 2 ** rnd, 16.0))  # back off between fresh ingests
    assert transformed is not None, (
        f"no ingested pair carried the {len(_TARGET)}-character target key; last keys "
        f"{sorted(records[next(iter(tags_now))])!r}"
    )
    for t, rec in transformed.items():
        raw, want = tags_now[t]
        assert rec[_TARGET] == want, f"event {t}: target key holds {rec[_TARGET]!r}, expected {want!r}"
        assert rec.get(_SOURCE) == raw, f"event {t}: source field became {rec.get(_SOURCE)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
