"""anything-but-prefix-list-withholds-every-value-under-a-listed-prefix."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-prefix-list-withholds-every-value-under-a-listed-prefix"
GROUP = "event-pattern"
SERVICES = ["events"]

_ABSENT = object()

# detail.v of each published event, and whether a rule excluding the prefixes "init" and
# "stop" must deliver it.
VALUES = {
    "exact-prefix": ("init", False),
    "under-first": ("initializing", False),
    "under-second": ("stopped", False),
    "array-all-under": (["init-a", "stop-b"], False),
    "absent": (_ABSENT, False),
    "outside": ("running", True),
    "upper-case": ("INITIALIZING", True),
    "prefix-inside": ("re-init", True),
    "shorter-than-prefix": ("ini", True),
    "array-one-outside": (["init-a", "running"], True),
}
WARM = "running"
QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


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


def _detail(case: str) -> dict:
    # The warm-up event carries the one value the probe rule matches.
    value, _ = VALUES.get(case, (WARM, True))
    return {"case": case} if value is _ABSENT else {"case": case, "v": value}


def _new_queue(ctx, sqs, label: str) -> tuple[str, str]:
    """A tagged queue owned by this run; returns (url, arn) with its delete registered."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-ebabpl-{label}-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _wire_rule(ctx, events, sqs, bus: str, label: str, pattern: dict, url: str, qarn: str):
    """A rule on ``bus`` whose matches land in the queue, which admits only that rule."""
    rule = ctx.unique_name(f"sim2real-ebabpl-{label}-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(
        lambda r=rule: events.delete_rule(Name=r, EventBusName=bus), "ResourceNotFoundException"
    ))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": qarn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    out = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": qarn}])
    ctx.on_cleanup(_teardown(
        lambda r=rule: events.remove_targets(Rule=r, EventBusName=bus, Ids=["sink"]),
        "ResourceNotFoundException",
    ))
    assert out["FailedEntryCount"] == 0, f"PutTargets refused the queue: {out['FailedEntries']!r}"


def _publish(events, bus: str, source: str, cases: list[str]) -> None:
    out = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "pattern-probe",
         "Detail": json.dumps(_detail(c))}
        for c in cases
    ])
    assert out["FailedEntryCount"] == 0, f"PutEvents refused entries: {out['Entries']!r}"


def _read(sqs, url: str) -> set[str]:
    """Cases carried by one long-poll receive; what was read is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", []
    )
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)
        ])
    return {json.loads(m["Body"])["detail"]["case"] for m in msgs}


def _verdict(events, ctx, pattern: dict, source: str, case: str) -> bool:
    envelope = {
        "version": "0", "id": "6f1c2e2a-0d4b-4c51-9a7e-3b8e2f0c9d11",
        "detail-type": "pattern-probe", "source": source, "account": ctx.account,
        "time": "2026-01-01T00:00:00Z", "region": ctx.region, "resources": [],
        "detail": _detail(case),
    }
    return events.test_event_pattern(
        EventPattern=json.dumps(pattern), Event=json.dumps(envelope)
    )["Result"]


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule excluding a list of prefixes withholds every value under any of them, an array whose
    elements all sit under one and an absent field, and still delivers the values that escape.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.ab-prefix-list.")
    probe = {"source": [source], "detail": {"v": [{"anything-but": {"prefix": ["init", "stop"]}}]}}

    probe_url, probe_arn = _new_queue(ctx, sqs, "probe")
    control_url, control_arn = _new_queue(ctx, sqs, "ctl")
    bus = ctx.unique_name("sim2real-ebabpl-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"
    ))
    _wire_rule(ctx, events, sqs, bus, "probe", probe, probe_url, probe_arn)
    _wire_rule(ctx, events, sqs, bus, "ctl", {"source": [source]}, control_url, control_arn)

    # A new rule may take a moment to start matching: re-send a matching event until both
    # rules have delivered one, so the graded batch meets two live rules.
    for _ in range(5):
        _publish(events, bus, source, ["warm"])
        warm_probe, warm_control = set(), set()
        for _ in range(3):
            warm_probe |= _read(sqs, probe_url)
            warm_control |= _read(sqs, control_url)
            if "warm" in warm_probe and "warm" in warm_control:
                break
        if "warm" in warm_probe and "warm" in warm_control:
            break
    else:
        raise AssertionError("neither rule delivered a matching warm-up event within 5 sends")

    cases = list(VALUES)
    _publish(events, bus, source, cases)
    start = time.monotonic()
    probe_got: set[str] = set()
    control_got: set[str] = set()
    while not set(cases) <= control_got:
        if time.monotonic() - start > 120:
            raise AssertionError(
                f"the catch-all rule delivered only {sorted(control_got)!r} of {sorted(cases)!r}"
            )
        control_got |= _read(sqs, control_url)
        probe_got |= _read(sqs, probe_url)
    latency = time.monotonic() - start
    # Hold the probe queue open well past the catch-all's own delivery time before reading
    # its contents as final.
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        probe_got |= _read(sqs, probe_url)
    probe_got.discard("warm")
    control_got.discard("warm")

    expected = {c for c, (_, hit) in VALUES.items() if hit}
    assert control_got == set(cases), (
        f"the catch-all rule delivered {sorted(control_got)!r}, expected every case"
    )
    assert probe_got == expected, (
        f'the anything-but prefix [init, stop] rule delivered {sorted(probe_got)!r}, expected exactly {sorted(expected)!r}'
    )
    verdicts = {c: _verdict(events, ctx, probe, source, c) for c in cases}
    disagree = {c: v for c, v in verdicts.items() if v != (c in expected)}
    assert disagree == {}, f"TestEventPattern disagreed with delivery on {disagree!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
