"""put-targets-target-arn-over-1600-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-target-arn-over-1600-characters-rejected"
GROUP = "rejection"
SERVICES = ["events"]

_ARN_MAX = 1600


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _target_ids(events, rule: str, bus: str) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        kwargs = {"Rule": rule, "EventBusName": bus}
        if token:
            kwargs["NextToken"] = token
        page = events.list_targets_by_rule(**kwargs)
        ids.update(t["Id"] for t in page["Targets"])
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutTargets refuses a target ARN longer than 1600 characters and attaches nothing,
    while the same rule accepts a well-formed queue ARN.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-arnlen-bus-")
    rule = ctx.unique_name("sim2real-arnlen-rule-")
    queue = ctx.unique_name("sim2real-arnlen-q-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": ["sim2real.arnlen"]}),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    long_arn = queue_arn + "x" * (_ARN_MAX + 1 - len(queue_arn))
    assert len(long_arn) == _ARN_MAX + 1, f"built an ARN of {len(long_arn)} characters"
    got = _refusal(
        lambda: events.put_targets(
            Rule=rule, EventBusName=bus, Targets=[{"Id": "too-long", "Arn": long_arn}]
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{long_arn}' at 'targets.1.member.arn' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_ARN_MAX}",
    )
    assert got == expected, f"a {_ARN_MAX + 1}-character target ARN gave {got!r}, expected {expected!r}"
    assert _target_ids(events, rule, bus) == set(), "the refused PutTargets left a target on the rule"

    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["queue"]),
            "ResourceNotFoundException",
        )
    )
    ok = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "queue", "Arn": queue_arn}])
    assert ok["FailedEntryCount"] == 0, f"the queue ARN was not accepted: {ok['FailedEntries']!r}"
    ids = _target_ids(events, rule, bus)
    assert ids == {"queue"}, f"ListTargetsByRule returned {sorted(ids)!r}, expected only 'queue'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
