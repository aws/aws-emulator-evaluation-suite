"""put-targets-propagate-tags-outside-enum-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-propagate-tags-outside-enum-rejected"
GROUP = "targets"
SERVICES = ["events"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it returned {out!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _target_ids(ev, rule: str, bus: str) -> list:
    pages = ev.get_paginator("list_targets_by_rule").paginate(Rule=rule, EventBusName=bus)
    return sorted(t["Id"] for page in pages for t in page["Targets"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutTargets refuses an EcsParameters.PropagateTags outside its one enum value at request
    validation, while TASK_DEFINITION passes it and meets the target-type check instead.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")

    queue = ctx.unique_name("sim2real-ptg-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    bus = ctx.unique_name("sim2real-ptg-bus-")
    ev.create_event_bus(Name=bus, Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    # A disabled rule matches nothing, so no target stored here is ever invoked.
    rule = ctx.unique_name("sim2real-ptg-rule-")
    ev.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": ["sim2real.propagate-tags"]}),
        State="DISABLED",
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    task_def = f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{rule}:1"

    def ecs_target(target_id: str, propagate: str) -> dict:
        return {
            "Id": target_id,
            "Arn": queue_arn,
            "EcsParameters": {"TaskDefinitionArn": task_def, "PropagateTags": propagate},
        }

    got = _refusal(
        lambda: ev.put_targets(Rule=rule, EventBusName=bus, Targets=[ecs_target("pt-bad", "SERVICE")])
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value 'SERVICE' at "
        "'targets.1.member.ecsParameters.propagateTags' failed to satisfy constraint: "
        "Member must satisfy enum value set: [TASK_DEFINITION]",
    )
    assert got == want, f"PropagateTags 'SERVICE' answered {got!r}, expected {want!r}"

    got = _refusal(
        lambda: ev.put_targets(
            Rule=rule, EventBusName=bus, Targets=[ecs_target("pt-enum", "TASK_DEFINITION")]
        )
    )
    want = ("ValidationException", "Parameter(s) EcsParameters not supported for target: pt-enum.")
    assert got == want, f"PropagateTags 'TASK_DEFINITION' answered {got!r}, expected {want!r}"
    assert _target_ids(ev, rule, bus) == [], "a refused target was stored on the rule"

    out = ev.put_targets(
        Rule=rule, EventBusName=bus, Targets=[{"Id": "pt-plain", "Arn": queue_arn}]
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["pt-plain"]),
            "ResourceNotFoundException",
        )
    )
    assert out["FailedEntryCount"] == 0, f"the plain target was refused: {out['FailedEntries']!r}"
    stored = _target_ids(ev, rule, bus)
    assert stored == ["pt-plain"], f"the rule holds targets {stored!r}, expected only 'pt-plain'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
