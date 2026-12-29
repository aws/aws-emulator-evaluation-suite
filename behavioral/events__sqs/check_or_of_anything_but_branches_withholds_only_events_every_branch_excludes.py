"""or-of-anything-but-branches-withholds-only-events-every-branch-excludes."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "or-of-anything-but-branches-withholds-only-events-every-branch-excludes"
GROUP = "event-pattern"
SERVICES = ["events", "sqs"]

QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"
TAGS = [{"Key": "sim2real", "Value": CHECK}]

# case -> (detail fields beside "case", whether the $or rule delivers it)
CASES = {
    "both-excluded": ({"color": "red", "size": "large"}, False),
    "color-escapes": ({"color": "blue", "size": "large"}, True),
    "size-escapes": ({"color": "red", "size": "small"}, True),
    "both-escape": ({"color": "blue", "size": "small"}, True),
    "color-excluded-size-absent": ({"color": "red"}, False),
    "size-excluded-color-absent": ({"size": "large"}, False),
    "size-absent-color-escapes": ({"color": "green"}, True),
}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the named not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _queue(ctx, sqs, role: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-orab-{role}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), QUEUE_GONE))
    assert re.fullmatch(rf"https?://\S+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue returned a URL that does not end in the account and queue name: {url!r}"
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"the queue's QueueArn has an unexpected shape: {arn!r}"
    )
    return url, arn


def _route(ctx, events, sqs, bus: str, pattern: dict, url: str, queue_arn: str) -> None:
    """A rule on ``bus`` with ``pattern`` whose one target is the queue, which admits only it."""
    rule = ctx.unique_name("sim2real-orab-rule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                               State="ENABLED", Tags=TAGS)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r, EventBusName=bus),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/"
                        rf"{re.escape(bus)}/{re.escape(rule)}", rule_arn), (
        f"PutRule returned a RuleArn with an unexpected shape: {rule_arn!r}"
    )
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, EventBusName=bus, Ids=["q"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"


def _drain(sqs, url: str) -> list[str]:
    """The ``case`` of each event received in one short poll; each message is deleted."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                              VisibilityTimeout=120).get("Messages", [])
    cases = []
    for msg in got:
        cases.append(json.loads(msg["Body"])["detail"]["case"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return cases


def _publish(events, bus: str, source: str, details: list[dict]) -> None:
    entries = [{"EventBusName": bus, "Source": source, "DetailType": "Garment",
                "Detail": json.dumps(d)} for d in details]
    sent = events.put_events(Entries=entries)
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused an entry: {sent['Entries']!r}"


def _collect(ctx, sqs, urls: dict, want: dict, what: str) -> dict:
    """Poll each queue until it holds every case ``want`` names for it; returns what each got."""
    seen = {k: set() for k in urls}
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(240.0, left - 90.0))
    while not all(seen[k] >= want[k] for k in urls):
        assert time.monotonic() < deadline, (
            f"{what}: queues received {({k: sorted(v) for k, v in seen.items()})!r}, "
            f"expected at least {({k: sorted(v) for k, v in want.items()})!r}"
        )
        for k, url in urls.items():
            seen[k].update(_drain(sqs, url))
    return seen


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule whose `$or` joins two `anything-but` branches delivers an event when either field
    escapes its exclusion and withholds it only when every branch excludes or lacks its field.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.orab.")

    bus = ctx.unique_name("sim2real-orab-bus-")
    events.create_event_bus(Name=bus, Tags=TAGS)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    or_url, or_arn = _queue(ctx, sqs, "or")
    all_url, all_arn = _queue(ctx, sqs, "all")
    or_pattern = {"source": [source], "$or": [
        {"detail": {"color": [{"anything-but": "red"}]}},
        {"detail": {"size": [{"anything-but": "large"}]}},
    ]}
    _route(ctx, events, sqs, bus, or_pattern, or_url, or_arn)
    # The source-only twin receives every event and bounds how long the $or queue is watched.
    _route(ctx, events, sqs, bus, {"source": [source]}, all_url, all_arn)
    urls = {"or": or_url, "all": all_url}

    # Both routes deliver before the graded events are sent.
    _publish(events, bus, source, [{"case": "warm", "color": "blue", "size": "small"}])
    _collect(ctx, sqs, urls, {"or": {"warm"}, "all": {"warm"}}, "warm-up")

    _publish(events, bus, source, [{"case": c, **fields} for c, (fields, _) in CASES.items()])
    start = time.monotonic()
    admitted = {c for c, (_, delivered) in CASES.items() if delivered}
    seen = _collect(ctx, sqs, urls, {"or": admitted, "all": set(CASES)}, "graded events")
    latency = time.monotonic() - start

    # Keep reading for max(10 s, 3x the twin's latency) so a wrongly delivered event is caught.
    hold = time.monotonic() + max(10.0, 3.0 * latency)
    while time.monotonic() < hold:
        seen["or"].update(_drain(sqs, or_url))
    extra = seen["or"] - admitted - {"warm"}
    assert not extra, (
        f"the $or rule delivered {sorted(extra)!r}, which every anything-but branch excludes; "
        f"it delivered {sorted(seen['or'])!r} in all"
    )
    assert seen["or"] >= admitted, f"the $or rule delivered only {sorted(seen['or'])!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
