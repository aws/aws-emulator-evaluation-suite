"""put-events-time-member-truncates-to-the-second-and-routes-a-time-prefix-rule."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-time-member-truncates-to-the-second-and-routes-a-time-prefix-rule"
GROUP = "event-time"
SERVICES = ["events"]

_MARK = {"Key": "sim2real", "Value": "put-events-time-member"}
# The undated entry's envelope time lies between the call's start and end; this margin absorbs
# the whole-second truncation and the client's clock offset.
_MARGIN = timedelta(seconds=5)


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


def _pull(sqs, url: str) -> list[dict]:
    """One short receive; every message is deleted and returned as its parsed envelope."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    envelopes = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        envelopes.append(json.loads(msg["Body"]))
    return envelopes


def _wire_rule(ctx, events, sqs, bus: str, pattern: dict) -> str:
    """A rule on ``bus`` delivering to a queue of its own; returns the queue URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-evtime-")[:80],
                           tags={_MARK["Key"]: _MARK["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-evtime-")[:64]
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=[_MARK],
                               EventPattern=json.dumps(pattern))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    added = events.put_targets(Rule=rule, EventBusName=bus,
                               Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, EventBusName=bus,
                                                                  Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    return url


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An entry's Time becomes the envelope time truncated to the whole second, a time-prefix rule
    routes on that value (23:59:59.999 stays on its day), and an entry without Time carries the
    time of the call.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.evtime.")

    day = (datetime.now(timezone.utc) - timedelta(days=1)).date()
    day_text = day.isoformat()
    earlier_day = day - timedelta(days=1)

    bus = ctx.unique_name("sim2real-evtime-")[:64]
    events.create_event_bus(Name=bus, Tags=[_MARK])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    dated_url = _wire_rule(ctx, events, sqs, bus,
                           {"source": [source], "time": [{"prefix": day_text}]})
    undated_url = _wire_rule(ctx, events, sqs, bus,
                             {"source": [source], "detail": {"tag": ["undated", "ready"]}})

    def at(d, hh, mm, ss, micro):
        return datetime(d.year, d.month, d.day, hh, mm, ss, micro, tzinfo=timezone.utc)

    # New rules may not route at once: resend one entry per rule until both have arrived.
    latency = None
    for attempt in range(8):
        sent_at = time.monotonic()
        ready = events.put_events(Entries=[
            {"EventBusName": bus, "Source": source, "DetailType": "readiness",
             "Time": at(day, 0, 0, 1, 0), "Detail": json.dumps({"tag": "ready-dated"})},
            {"EventBusName": bus, "Source": source, "DetailType": "readiness",
             "Detail": json.dumps({"tag": "ready"})},
        ])
        assert ready["FailedEntryCount"] == 0, f"a readiness entry failed: {ready['Entries']!r}"
        seen_dated = seen_undated = False
        while time.monotonic() - sent_at < 15 and not (seen_dated and seen_undated):
            seen_dated |= any(e["detail"].get("tag") == "ready-dated" for e in _pull(sqs, dated_url))
            seen_undated |= any(e["detail"].get("tag") == "ready" for e in _pull(sqs, undated_url))
        if seen_dated and seen_undated:
            latency = time.monotonic() - sent_at
            break
        assert attempt < 7, (
            f"readiness not delivered in 8 attempts: dated rule {seen_dated}, "
            f"undated rule {seen_undated}"
        )

    plan = [
        ("midday", at(day, 12, 34, 56, 789000)),
        ("last-instant", at(day, 23, 59, 59, 999000)),
        ("day-before", at(earlier_day, 12, 34, 56, 0)),
        ("undated", None),
    ]
    entries = []
    for tag, when in plan:
        entry = {"EventBusName": bus, "Source": source, "DetailType": "graded",
                 "Detail": json.dumps({"tag": tag})}
        if when is not None:
            entry["Time"] = when
        entries.append(entry)
    started = time.monotonic()
    called_at = datetime.now(timezone.utc)
    resp = events.put_events(Entries=entries)
    returned_at = datetime.now(timezone.utc)
    assert resp["FailedEntryCount"] == 0, f"an entry failed: {resp['Entries']!r}"
    ids = {r["EventId"]: tag for (tag, _), r in zip(plan, resp["Entries"])}
    assert len(ids) == len(plan), f"EventIds are not distinct: {resp['Entries']!r}"

    dated: dict[str, dict] = {}
    undated: dict[str, dict] = {}
    stray: list[tuple[str, str]] = []

    def collect() -> None:
        for queue, store in ((dated_url, dated), (undated_url, undated)):
            for env in _pull(sqs, queue):
                if env["id"] in ids:
                    store[ids[env["id"]]] = env
                elif env.get("detail-type") != "readiness":
                    stray.append((queue == dated_url and "dated" or "undated", env["id"]))

    while not ({"midday", "last-instant"} <= set(dated) and "undated" in undated):
        assert time.monotonic() - started < 120, (
            f"within 120 s the dated rule got {sorted(dated)!r} and the undated rule "
            f"{sorted(undated)!r}"
        )
        collect()
    graded_latency = time.monotonic() - started

    assert dated["midday"]["time"] == f"{day_text}T12:34:56Z", (
        f"Time {day_text} 12:34:56.789 was delivered as {dated['midday']['time']!r}"
    )
    assert dated["last-instant"]["time"] == f"{day_text}T23:59:59Z", (
        f"Time {day_text} 23:59:59.999 was delivered as {dated['last-instant']['time']!r}"
    )
    undated_time = datetime.strptime(undated["undated"]["time"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)
    assert called_at - _MARGIN <= undated_time <= returned_at + _MARGIN, (
        f"the entry without Time was stamped {undated['undated']['time']!r}; the call ran from "
        f"{called_at.isoformat()!r} to {returned_at.isoformat()!r}"
    )

    # The day-before entry matches neither rule, and the undated one is not on the rule's day.
    window_end = time.monotonic() + max(10.0, 3 * latency, 3 * graded_latency)
    while time.monotonic() < window_end:
        collect()
    wrong = sorted(t for t in dated if t not in ("midday", "last-instant"))
    wrong += sorted(f"undated-rule:{t}" for t in undated if t != "undated")
    assert wrong == [] and stray == [], (
        f"entries reached a rule their time or detail does not match: {wrong!r}, "
        f"unknown events: {stray!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
