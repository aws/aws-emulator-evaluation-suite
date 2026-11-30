"""deleted-rule-stops-delivering-while-a-sibling-rule-on-the-same-pattern-keeps-delivering."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-rule-stops-delivering-while-a-sibling-rule-on-the-same-pattern-keeps-delivering"
GROUP = "rule-lifecycle"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.rule-removal"
_DETAIL_TYPE = "OrderPlaced"
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_QUIET_S = 30.0
_HOLD_S = 10.0


def _budget_s(ctx, wanted: float) -> float:
    """``wanted`` seconds, cut to the time left minus a cleanup margin, never under half of it."""
    left = ctx.time_left()
    return wanted if left is None else max(1.0, min(wanted, max(left - 60.0, left / 2)))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drain(sqs, url: str) -> list[str]:
    """Receive and delete what the queue holds now; return the ``detail.marker`` of each event."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    markers = []
    for msg in resp.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        markers.append(json.loads(msg["Body"]).get("detail", {}).get("marker"))
    return markers


def _put(events, bus: str, marker: str) -> None:
    resp = events.put_events(
        Entries=[
            {
                "EventBusName": bus,
                "Source": _SOURCE,
                "DetailType": _DETAIL_TYPE,
                "Detail": json.dumps({"marker": marker}),
            }
        ]
    )
    assert resp["FailedEntryCount"] == 0, f"PutEvents refused the entry: {resp['Entries']!r}"


def _queue_policy(queue_arn: str, rule_arn: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "events.amazonaws.com"},
                    "Action": "sqs:SendMessage",
                    "Resource": queue_arn,
                    "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
                }
            ],
        }
    )


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Once a rule is deleted its queue receives no further events, while a sibling rule with the
    same pattern on the same bus still delivers each event, and the deleted rule reads as not found.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-behav-rmbus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK[:200]}])
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException")
    )

    pattern = json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]})
    wiring = {}
    for label in ("doomed", "kept"):
        rule = ctx.unique_name(f"sim2real-behav-{label}-")
        rule_arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=pattern)["RuleArn"]
        ctx.on_cleanup(
            _teardown(
                lambda r=rule: events.delete_rule(Name=r, EventBusName=bus, Force=True),
                "ResourceNotFoundException",
            )
        )
        queue = ctx.unique_name(f"sim2real-behav-{label}-q-")
        url = sqs.create_queue(QueueName=queue, tags={"sim2real": "rule-removal"})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
        queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
            "Attributes"
        ]["QueueArn"]
        sqs.set_queue_attributes(
            QueueUrl=url, Attributes={"Policy": _queue_policy(queue_arn, rule_arn)}
        )
        put = events.put_targets(
            Rule=rule, EventBusName=bus, Targets=[{"Id": "queue", "Arn": queue_arn}]
        )
        ctx.on_cleanup(
            _teardown(
                lambda r=rule: events.remove_targets(Rule=r, EventBusName=bus, Ids=["queue"]),
                "ResourceNotFoundException",
            )
        )
        assert put["FailedEntryCount"] == 0, f"PutTargets refused {label}: {put['FailedEntries']!r}"
        wiring[label] = (rule, url)

    doomed_rule, doomed_url = wiring["doomed"]
    kept_rule, kept_url = wiring["kept"]

    # Positive control: both rules deliver. A just-created rule may miss its first event, so a
    # fresh marker is sent every 10 s until both queues hold one.
    seen = {"doomed": set(), "kept": set()}
    sent = []
    timeout_s = _budget_s(ctx, 120.0)
    deadline = time.monotonic() + timeout_s
    last_send = -1e9
    while not (seen["doomed"] & seen["kept"]):
        if time.monotonic() - last_send >= 10.0:
            sent.append(f"before-{len(sent)}")
            _put(events, bus, sent[-1])
            last_send = time.monotonic()
        seen["doomed"].update(_drain(sqs, doomed_url))
        seen["kept"].update(_drain(sqs, kept_url))
        expired = time.monotonic() >= deadline
        if expired and timeout_s < 120.0:
            raise TimeoutError(
                "positive control: both rules must deliver the same event: the run budget ended "
                "first; not graded"
            )
        assert not expired, (
            f"positive control: markers {sent!r} reached doomed={sorted(seen['doomed'])!r} "
            f"kept={sorted(seen['kept'])!r}; both rules must deliver the same event"
        )

    events.remove_targets(Rule=doomed_rule, EventBusName=bus, Ids=["queue"])
    events.delete_rule(Name=doomed_rule, EventBusName=bus)

    code, message = _refusal(lambda: events.describe_rule(Name=doomed_rule, EventBusName=bus))
    got = (code, message.replace(doomed_rule, "<rule>").replace(bus, "<bus>"))
    want = ("ResourceNotFoundException", "Rule <rule> does not exist on EventBus <bus>.")
    assert got == want, f"DescribeRule on the deleted rule: expected {want!r}, got {got!r}"

    list_timeout_s = _budget_s(ctx, 30.0)
    list_deadline = time.monotonic() + list_timeout_s
    while True:
        listed = [
            r["Name"]
            for page in events.get_paginator("list_rules").paginate(
                EventBusName=bus, NamePrefix="sim2real-behav-"
            )
            for r in page["Rules"]
        ]
        if listed == [kept_rule] or time.monotonic() > list_deadline:
            break
        time.sleep(1.0)
    if listed != [kept_rule] and list_timeout_s < 30.0:
        raise TimeoutError(
            "ListRules on the bus must hold only the surviving rule: the run budget ended first; "
            "not graded"
        )
    assert listed == [kept_rule], (
        f"ListRules on the bus must hold only the surviving rule, got {len(listed)} names "
        f"(surviving rule present: {kept_rule in listed}, deleted rule present: "
        f"{doomed_rule in listed})"
    )

    # Rule deletion reaches event routing eventually, not at once, and until it has, an event may
    # still reach the deleted rule's queue. A fresh event is sent every 5 s until, over a fixed
    # quiet window, every event sent reached the surviving rule's queue and none the deleted
    # rule's, watched a fixed hold past the newest; an event reaching it restarts the window.
    sent_at: dict = {}
    kept_seen: set = set()
    leaks: list = []
    quiet_from = time.monotonic()
    last_send = -1e9
    timeout_s = _budget_s(ctx, 300.0)
    deadline = time.monotonic() + timeout_s
    while True:
        now = time.monotonic()
        if now - quiet_from < _QUIET_S and now - last_send >= 5.0:
            marker = f"after-delete-{len(sent_at)}"
            _put(events, bus, marker)
            sent_at[marker] = last_send = now
        kept_seen.update(_drain(sqs, kept_url))
        for marker in _drain(sqs, doomed_url):
            if marker in sent_at and sent_at[marker] >= quiet_from:
                leaks.append(marker)
                quiet_from = time.monotonic()
        window = [m for m, t in sent_at.items() if t >= quiet_from]
        if now - quiet_from >= _QUIET_S + _HOLD_S and window and set(window) <= kept_seen:
            break
        expired = time.monotonic() >= deadline
        if expired and timeout_s < 300.0:
            raise TimeoutError(
                f"no {_QUIET_S:.0f} s window passed in which the deleted rule's queue received "
                "none of the fresh events: the run budget ended first; not graded"
            )
        assert not expired, (
            f"no {_QUIET_S:.0f} s window passed in which the deleted rule's queue received none of "
            f"the fresh events and the surviving rule's queue received each; it received {leaks!r}, "
            f"the surviving queue is missing {sorted(set(window) - kept_seen)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
