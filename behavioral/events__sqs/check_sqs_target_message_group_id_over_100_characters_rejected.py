"""sqs-target-message-group-id-over-100-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-target-message-group-id-over-100-characters-rejected"
GROUP = "rejection"
SERVICES = ["events", "sqs"]

_GROUP_MAX = 100
_SOURCE = "sim2real.fifogroup"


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


def _targets(events, rule: str, bus: str) -> list[dict]:
    found: list[dict] = []
    token = None
    while True:
        kwargs = {"Rule": rule, "EventBusName": bus}
        if token:
            kwargs["NextToken"] = token
        page = events.list_targets_by_rule(**kwargs)
        found.extend(page["Targets"])
        token = page.get("NextToken")
        if not token:
            return found


def _first_message(sqs, url: str, budget_s: float = 120.0) -> dict:
    """The first message to reach ``url``, with its system attributes; delivery is asynchronous."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", [])
        if msgs:
            return msgs[0]
    raise AssertionError(f"no event reached the FIFO queue within {budget_s:.0f}s")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A FIFO queue target's MessageGroupId of 101 characters is refused and attaches nothing;
    one of exactly 100 is accepted and is the group of the message the event delivers.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-fifogrp-bus-")
    rule = ctx.unique_name("sim2real-fifogrp-rule-")
    queue = ctx.unique_name("sim2real-fifogrp-q-") + ".fifo"
    marker = ctx.unique_name("m-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    url = sqs.create_queue(
        QueueName=queue,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    over = "g" * (_GROUP_MAX + 1)
    got = _refusal(
        lambda: events.put_targets(
            Rule=rule,
            EventBusName=bus,
            Targets=[{"Id": "over", "Arn": queue_arn, "SqsParameters": {"MessageGroupId": over}}],
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at "
        "'targets.1.member.sqsParameters.messageGroupId' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_GROUP_MAX}",
    )
    assert got == expected, f"a {len(over)}-character group id gave {got!r}, expected {expected!r}"
    assert _targets(events, rule, bus) == [], "the refused PutTargets left a target on the rule"

    group = "g" * _GROUP_MAX
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["at-limit"]),
            "ResourceNotFoundException",
        )
    )
    ok = events.put_targets(
        Rule=rule,
        EventBusName=bus,
        Targets=[{"Id": "at-limit", "Arn": queue_arn, "SqsParameters": {"MessageGroupId": group}}],
    )
    assert ok["FailedEntryCount"] == 0, f"the 100-character group id was refused: {ok['FailedEntries']!r}"
    stored = [t.get("SqsParameters", {}).get("MessageGroupId") for t in _targets(events, rule, bus)]
    assert stored == [group], f"ListTargetsByRule stored group ids of lengths {[len(s or '') for s in stored]!r}"

    sent = events.put_events(Entries=[{
        "EventBusName": bus,
        "Source": _SOURCE,
        "DetailType": "fifo group",
        "Detail": json.dumps({"marker": marker}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed an entry: {sent['Entries']!r}"

    msg = _first_message(sqs, url)
    delivered = json.loads(msg["Body"])
    assert delivered["detail"] == {"marker": marker}, f"the queue received detail {delivered['detail']!r}"
    got_group = msg["Attributes"]["MessageGroupId"]
    assert got_group == group, f"the message's group id has {len(got_group)} characters, expected {_GROUP_MAX}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
