"""put-targets-input-paths-map-key-outside-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-input-paths-map-key-outside-pattern-rejected"
GROUP = "input-transformer"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.transform.keys"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _target_ids(events, rule: str, bus: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"Rule": rule, "EventBusName": bus}
    while True:
        page = events.list_targets_by_rule(**kwargs)
        ids.extend(t["Id"] for t in page["Targets"])
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _deliver(events, sqs, url: str, bus: str, marker: str) -> str:
    """Send one event carrying ``marker`` until a body arrives in the queue; resends bound rule warm-up."""
    entry = {
        "Source": _SOURCE,
        "DetailType": "key-probe",
        "Detail": json.dumps({"order": {"id": marker, "state": "packed"}}),
        "EventBusName": bus,
    }
    for _ in range(8):
        sent = events.put_events(Entries=[entry])
        assert sent["FailedEntryCount"] == 0, f"PutEvents failed an entry: {sent['Entries']!r}"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
            for m in got.get("Messages", []):
                sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
                return m["Body"]
    raise AssertionError("no transformed event reached the queue after 8 sends over 120 s")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:eventing",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """An InputPathsMap key holding a character outside [A-Za-z0-9_-] is refused and adds no target,
    while a key using underscore and hyphen is stored and fills the template of the delivered event.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-keys-")
    rule = ctx.unique_name("sim2real-xsvc-keys-rule-")
    queue = ctx.unique_name("sim2real-xsvc-keys-q-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=url),
            "AWS.SimpleQueueService.NonExistentQueue",
            "QueueDoesNotExist",
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    events.create_event_bus(Name=bus, Tags=tag_list)
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException")
    )
    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=tag_list,
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
        )
    )

    policy = {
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
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    bad_key = "order.id"
    code, message = _refusal(
        lambda: events.put_targets(
            Rule=rule,
            EventBusName=bus,
            Targets=[
                {
                    "Id": "dotted",
                    "Arn": queue_arn,
                    "InputTransformer": {
                        "InputPathsMap": {bad_key: "$.detail.order.id"},
                        "InputTemplate": '{"ref": <order.id>}',
                    },
                }
            ],
        )
    )
    expected = (
        "1 validation error detected: Value '{order.id=$.detail.order.id}' at "
        "'targets.1.member.inputTransformer.inputPathsMap' failed to satisfy constraint: "
        "Map keys must satisfy constraint: [Member must have length less than or equal to 256, "
        "Member must have length greater than or equal to 1, "
        "Member must satisfy regular expression pattern: [A-Za-z0-9\\_\\-]+]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a dotted InputPathsMap key gave {(code, message)!r}, expected ValidationException {expected!r}"
    )
    assert _target_ids(events, rule, bus) == [], (
        f"the refused PutTargets left targets {_target_ids(events, rule, bus)!r} on the rule"
    )

    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["legal"]),
            "ResourceNotFoundException",
        )
    )
    good_key = "order_id-1"
    added = events.put_targets(
        Rule=rule,
        EventBusName=bus,
        Targets=[
            {
                "Id": "legal",
                "Arn": queue_arn,
                "InputTransformer": {
                    "InputPathsMap": {good_key: "$.detail.order.id", "st": "$.detail.order.state"},
                    "InputTemplate": '{"ref": <order_id-1>, "phase": <st>}',
                },
            }
        ],
    )
    assert added["FailedEntryCount"] == 0, f"the legal key was refused: {added['FailedEntries']!r}"
    # A new target may be listed late; poll until it converges.
    deadline = time.monotonic() + 60
    stored = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    while not stored and time.monotonic() < deadline:
        time.sleep(3)
        stored = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [t["Id"] for t in stored] == ["legal"], f"targets after the legal put: {stored!r}"
    paths = stored[0]["InputTransformer"]["InputPathsMap"]
    assert paths == {good_key: "$.detail.order.id", "st": "$.detail.order.state"}, (
        f"stored InputPathsMap is {paths!r}"
    )

    marker = ctx.unique_name("ord-")
    body = _deliver(events, sqs, url, bus, marker)
    assert json.loads(body) == {"ref": marker, "phase": "packed"}, (
        f"the delivered body {body!r} is not the template filled from the event"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
