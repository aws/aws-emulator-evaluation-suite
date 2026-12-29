"""default-bus-takes-put-events-by-omitted-name-by-name-and-by-arn."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-bus-takes-put-events-by-omitted-name-by-name-and-by-arn"
GROUP = "put-events"
SERVICES = ["events"]

_TAG = [{"Key": "sim2real", "Value": "default-bus-addressing"}]
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_DELIVERY_BUDGET_S = 150.0
_WARMUP = "warm-up"
_EVENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_for_rule(ctx, sqs, rule_arn: str) -> tuple[str, str]:
    """A tagged queue that admits SendMessage from ``rule_arn`` alone."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-defbus-q-"),
                           tags={"sim2real": "default-bus-addressing"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _rule_to_queue(ctx, events, sqs, bus: str, source: str) -> str:
    """A rule on ``bus`` matching ``source``, targeting a queue of its own; returns the queue URL."""
    name = ctx.unique_name("sim2real-defbus-r-")
    rule_arn = events.put_rule(Name=name, EventBusName=bus, Tags=_TAG,
                               EventPattern=json.dumps({"source": [source]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda n=name, b=bus: events.delete_rule(Name=n, EventBusName=b),
                             "ResourceNotFoundException"))
    url, arn = _queue_for_rule(ctx, sqs, rule_arn)
    put = events.put_targets(Rule=name, EventBusName=bus, Targets=[{"Id": "q", "Arn": arn}])
    ctx.on_cleanup(_teardown(
        lambda n=name, b=bus: events.remove_targets(Rule=n, EventBusName=b, Ids=["q"]),
        "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets on {bus!r} failed: {put['FailedEntries']!r}"
    return url


def _drain(sqs, url: str) -> list[dict]:
    """Every non-warm-up event envelope one receive returns, each message deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        ev = json.loads(m["Body"])
        if ev.get("detail-type") != _WARMUP:
            out.append(ev)
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _wait_until_routed(ctx, events, sqs, bus: str, source: str, url: str) -> None:
    """Send one warm-up entry at a time until one reaches ``url``, so the queue policy is in effect."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, left - 120.0))
    deadline = time.monotonic() + budget
    for _ in range(10):
        events.put_events(Entries=[
            {"EventBusName": bus, "Source": source, "DetailType": _WARMUP, "Detail": "{}"}
        ])
        resend_at = time.monotonic() + 12.0
        while time.monotonic() < resend_at:
            resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
            msgs = resp.get("Messages", [])
            for m in msgs:
                sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if any(json.loads(m["Body"]).get("detail-type") == _WARMUP for m in msgs):
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"no warm-up entry reached the queue on {bus!r} in {budget:.0f}s")
    raise AssertionError(f"no warm-up entry reached the queue on {bus!r} after 10 sends")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutEvents entries that omit EventBusName, name "default" or give the default bus ARN all
    land on the default bus and reach its rule under their own EventIds, while a custom bus rule
    with the same pattern receives only the entry addressed to that bus.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    default_bus = events.describe_event_bus(Name="default")
    assert default_bus["Name"] == "default", f"DescribeEventBus(default) named {default_bus['Name']!r}"
    default_arn = default_bus["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-bus/default", default_arn
    ), f"default bus ARN has the shape {default_arn!r}"

    custom = ctx.unique_name("sim2real-defbus-")
    events.create_event_bus(Name=custom, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=custom), "ResourceNotFoundException"))

    source = ctx.unique_name("sim2real.defbus.")
    default_url = _rule_to_queue(ctx, events, sqs, "default", source)
    custom_url = _rule_to_queue(ctx, events, sqs, custom, source)
    _wait_until_routed(ctx, events, sqs, "default", source, default_url)
    _wait_until_routed(ctx, events, sqs, custom, source, custom_url)

    labels = ["omitted", "by-name", "by-arn", "custom"]
    entries = [
        {"Source": source, "DetailType": "addressing", "Detail": json.dumps({"label": labels[0]})},
        {"Source": source, "DetailType": "addressing", "Detail": json.dumps({"label": labels[1]}),
         "EventBusName": "default"},
        {"Source": source, "DetailType": "addressing", "Detail": json.dumps({"label": labels[2]}),
         "EventBusName": default_arn},
        {"Source": source, "DetailType": "addressing", "Detail": json.dumps({"label": labels[3]}),
         "EventBusName": custom},
    ]
    sent = events.put_events(Entries=entries)
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"
    assert len(sent["Entries"]) == len(entries), f"{len(sent['Entries'])} result entries for 4 sent"
    ids = {labels[i]: e.get("EventId") for i, e in enumerate(sent["Entries"])}
    assert all(isinstance(i, str) and _EVENT_ID.fullmatch(i) for i in ids.values()), (
        f"EventIds by entry: {ids!r}, expected UUIDs"
    )
    assert len(set(ids.values())) == 4, f"EventIds by entry: {ids!r}"

    want_default = {"omitted", "by-name", "by-arn"}
    want_custom = {"custom"}
    on_default: list[dict] = []
    on_custom: list[dict] = []

    def labels_of(evs):
        return {e.get("detail", {}).get("label") for e in evs}

    left = ctx.time_left()
    budget = _DELIVERY_BUDGET_S if left is None else max(20.0, min(_DELIVERY_BUDGET_S, left - 60.0))
    start = time.monotonic()
    while not (want_default <= labels_of(on_default) and want_custom <= labels_of(on_custom)):
        on_default.extend(_drain(sqs, default_url))
        on_custom.extend(_drain(sqs, custom_url))
        if time.monotonic() - start > budget:
            raise AssertionError(
                f"after {budget:.0f}s the default rule saw {sorted(map(str, labels_of(on_default)))} "
                f"and the custom rule {sorted(map(str, labels_of(on_custom)))}"
            )
    latency = time.monotonic() - start

    # Hold both queues for a window sized from the measured delivery, so a stray entry shows up.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        on_default.extend(_drain(sqs, default_url))
        on_custom.extend(_drain(sqs, custom_url))

    assert labels_of(on_default) == want_default, (
        f"the default bus rule received {sorted(map(str, labels_of(on_default)))}, expected "
        f"{sorted(want_default)}"
    )
    assert labels_of(on_custom) == want_custom, (
        f"the custom bus rule received {sorted(map(str, labels_of(on_custom)))}, expected ['custom']"
    )
    for ev in on_default + on_custom:
        label = ev["detail"]["label"]
        assert ev["id"] == ids[label], f"event {label!r} arrived as id {ev['id']!r}, PutEvents gave {ids[label]!r}"
        assert ev["source"] == source and ev["detail-type"] == "addressing", (
            f"event {label!r} arrived with source {ev['source']!r} and detail-type {ev['detail-type']!r}"
        )
        assert ev["account"] == ctx.account and ev["region"] == ctx.region, (
            f"event {label!r} arrived for account shape {len(ev['account'])} digits, region {ev['region']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
