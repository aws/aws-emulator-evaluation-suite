"""put-targets-role-arn-over-1600-characters-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-role-arn-over-1600-characters-rejected"
GROUP = "targets"
SERVICES = ["events"]

_TARGET_ID = "len-probe"


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _role_arn(account: str, length: int) -> str:
    """A role ARN in this account padded with path segments to exactly ``length`` characters."""
    head = f"arn:aws:iam::{account}:role/"
    tail = "/sim2real-role"
    room = length - len(head) - len(tail)
    segments = []
    while room > 0:
        piece = "p" * min(room - 1, 63) if room > 1 else ""
        if not piece:
            break
        segments.append(piece)
        room -= len(piece) + 1
    path = "/".join(segments)
    arn = head + path + tail + ("x" * (length - len(head + path + tail)))
    assert len(arn) == length, f"built a {len(arn)}-character role ARN, wanted {length}"
    return arn


def _targets(events, rule: str, bus: str) -> list[dict]:
    pages = events.get_paginator("list_targets_by_rule").paginate(Rule=rule, EventBusName=bus)
    return [t for page in pages for t in page["Targets"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A target RoleArn of exactly 1600 characters is stored verbatim, while one of 1601 is refused
    as a whole request and leaves the rule's stored target as it was.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    account = ctx.account
    bus = ctx.unique_name("sim2real-rolelen-bus-")
    rule = ctx.unique_name("sim2real-rolelen-rule-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-rolelen-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException")
    )
    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [f"sim2real.{rule}"]}),
        State="DISABLED",
        Tags=tag,
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
        )
    )
    sqs.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={
            "Policy": json.dumps(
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
        },
    )

    at_limit = _role_arn(account, 1600)
    over_limit = _role_arn(account, 1601)

    put = events.put_targets(
        Rule=rule,
        EventBusName=bus,
        Targets=[{"Id": _TARGET_ID, "Arn": queue_arn, "RoleArn": at_limit}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=[_TARGET_ID]),
            "ResourceNotFoundException",
        )
    )
    assert put.get("FailedEntryCount") == 0, f"the 1600-character RoleArn failed: {put!r}"
    stored = _targets(events, rule, bus)
    assert [(t["Id"], t["Arn"], t.get("RoleArn")) for t in stored] == [
        (_TARGET_ID, queue_arn, at_limit)
    ], f"the rule lists {len(stored)} target(s) not holding the 1600-character RoleArn verbatim"

    got = _error(
        lambda: events.put_targets(
            Rule=rule,
            EventBusName=bus,
            Targets=[{"Id": _TARGET_ID, "Arn": queue_arn, "RoleArn": over_limit}],
        )
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over_limit}' at 'targets.1.member.roleArn' "
        "failed to satisfy constraint: Member must have length less than or equal to 1600",
    ), f"a 1601-character RoleArn gave {got!r}"

    after = _targets(events, rule, bus)
    assert [(t["Id"], t.get("RoleArn")) for t in after] == [(_TARGET_ID, at_limit)], (
        f"after the refused update the rule lists {len(after)} target(s), "
        f"RoleArn lengths {[len(t.get('RoleArn') or '') for t in after]!r}, expected one of 1600"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
