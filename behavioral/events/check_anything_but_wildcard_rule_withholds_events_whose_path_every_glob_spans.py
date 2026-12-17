"""anything-but-wildcard-rule-withholds-events-whose-path-every-glob-spans."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-wildcard-rule-withholds-events-whose-path-every-glob-spans"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

# The second glob escapes its first star, so it spans only a literal "*" there.
GLOBS = ["*/lib/*", "build-\\*-*"]

# (case, value at detail.path or the ABSENT marker, delivered through the anything-but rule?)
ABSENT = object()
CASES = [
    ("lib-path", "/usr/lib/libz.so", False),
    ("bin-path", "/usr/bin/env", True),
    ("lib-without-leading-slash", "lib/libz.so", True),
    ("literal-star-build", "build-*-nightly", False),
    ("digit-build", "build-7-nightly", True),
    ("all-elements-spanned", ["/a/lib/x", "build-*-y"], False),
    ("one-element-escapes", ["/a/lib/x", "/a/bin/y"], True),
    ("path-absent", ABSENT, False),
]

_NO_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-abwc-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_NO_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _wire(ctx, events, sqs, bus: str, pattern: dict, url: str, queue_arn: str) -> None:
    """A rule on ``bus`` sending what ``pattern`` matches to one queue that admits only that rule."""
    rule = ctx.unique_name("sim2real-abwc-rule-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    out = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    assert out["FailedEntryCount"] == 0, f"PutTargets failed: {out['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["q"]),
                             "ResourceNotFoundException"))


def _drain(sqs, url: str) -> list[str]:
    """The ``detail.case`` of every event one short poll returns, deleting what it read."""
    seen = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        seen.append(json.loads(msg["Body"])["detail"]["case"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule whose `anything-but` lists two `wildcard` globs, one with an escaped star, withholds
    every event whose path a glob spans, every all-spanned array and an absent path; it delivers the rest.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.abwc.")

    bus = ctx.unique_name("sim2real-abwc-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    screened_url, screened_arn = _queue(ctx, sqs, "screened")
    every_url, every_arn = _queue(ctx, sqs, "every")
    _wire(ctx, events, sqs, bus,
          {"source": [source], "detail": {"path": [{"anything-but": {"wildcard": GLOBS}}]}},
          screened_url, screened_arn)
    # The source-only twin receives every event, which bounds how long the screened queue is watched.
    _wire(ctx, events, sqs, bus, {"source": [source]}, every_url, every_arn)

    entries = []
    for case, value, _ in CASES:
        detail = {"case": case} if value is ABSENT else {"case": case, "path": value}
        entries.append({"EventBusName": bus, "Source": source, "DetailType": "ArtifactWritten",
                        "Detail": json.dumps(detail)})
    sent = events.put_events(Entries=entries)
    assert sent["FailedEntryCount"] == 0, f"PutEvents rejected an entry: {sent['Entries']!r}"
    start = time.monotonic()

    all_cases = {case for case, _, _ in CASES}
    admitted = {case for case, _, delivered in CASES if delivered}
    everything: list[str] = []
    screened: list[str] = []
    while not (set(everything) >= all_cases and set(screened) >= admitted):
        assert time.monotonic() - start < 180, (
            f"in 180 s the twin delivered {sorted(everything)!r} of {sorted(all_cases)!r} and the "
            f"anything-but rule {sorted(screened)!r} of {sorted(admitted)!r}"
        )
        everything += _drain(sqs, every_url)
        screened += _drain(sqs, screened_url)
    latency = time.monotonic() - start

    # Keep watching for max(10 s, 3x the twin's latency) so a late, wrongly matched event is seen.
    hold = time.monotonic() + max(10.0, 3.0 * latency)
    while time.monotonic() < hold:
        screened += _drain(sqs, screened_url)
        everything += _drain(sqs, every_url)

    assert sorted(set(everything)) == sorted(all_cases), (
        f"the source-only twin delivered {sorted(set(everything))!r}, expected {sorted(all_cases)!r}"
    )
    assert sorted(set(screened)) == sorted(admitted), (
        f"the anything-but wildcard rule delivered {sorted(screened)!r}, expected exactly "
        f"{sorted(admitted)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
