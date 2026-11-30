"""target-input-path-over-256-characters-rejected-while-at-limit-path-delivers."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-input-path-over-256-characters-rejected-while-at-limit-path-delivers"
GROUP = "targets"
SERVICES = ["events", "sqs"]

_TARGET_ID = "path-probe"
_PREFIX = "$.detail."
# The detail key whose JSONPath is exactly 256 characters, and a one-letter-longer sibling.
_KEY = "k" * (256 - len(_PREFIX))
_LONG_KEY = _KEY + "k"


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


def _send(events, bus: str, source: str, marker: str) -> None:
    detail = {_KEY: {"marker": marker}, _LONG_KEY: {"marker": "wrong-key"}, "other": 1}
    resp = events.put_events(
        Entries=[
            {
                "EventBusName": bus,
                "Source": source,
                "DetailType": "path-probe",
                "Detail": json.dumps(detail),
            }
        ]
    )
    assert resp.get("FailedEntryCount") == 0, f"PutEvents reported a failed entry: {resp!r}"


def _drain(sqs, queue_url: str) -> list[dict]:
    msgs = sqs.receive_message(
        QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5
    ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _await_marker(sqs, events, queue_url, bus, source, *, resend: bool, budget_s: float = 120.0):
    """The body that carried a fresh marker, re-sending while a new rule's routing goes live."""
    deadline = time.monotonic() + budget_s
    seen: list = []
    marker = uuid.uuid4().hex
    _send(events, bus, source, marker)
    sent = 1
    while True:
        for body in _drain(sqs, queue_url):
            if body == {"marker": marker}:
                return marker, body
            seen.append(body)
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no delivery carried marker after {sent} event(s); other bodies: {seen[:3]!r}"
            )
        if resend and sent < 12:
            marker = uuid.uuid4().hex
            _send(events, bus, source, marker)
            sent += 1


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A target InputPath of exactly 256 characters delivers only the value it selects, while a
    257-character path is refused and the stored target keeps delivering through its old path.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-inpath-bus-")
    rule = ctx.unique_name("sim2real-inpath-rule-")
    source = f"sim2real.{rule}"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-inpath-q-"), tags={"sim2real": CHECK}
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
        EventPattern=json.dumps({"source": [source]}),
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

    at_limit = _PREFIX + _KEY
    over_limit = _PREFIX + _LONG_KEY
    assert (len(at_limit), len(over_limit)) == (256, 257), (
        f"path lengths are {len(at_limit)} and {len(over_limit)}"
    )

    put = events.put_targets(
        Rule=rule,
        EventBusName=bus,
        Targets=[{"Id": _TARGET_ID, "Arn": queue_arn, "InputPath": at_limit}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=[_TARGET_ID]),
            "ResourceNotFoundException",
        )
    )
    assert put.get("FailedEntryCount") == 0, f"the 256-character InputPath failed: {put!r}"
    events.enable_rule(Name=rule, EventBusName=bus)

    _, body = _await_marker(sqs, events, queue_url, bus, source, resend=True)
    assert set(body) == {"marker"}, f"the delivered body has keys {sorted(body)!r}"

    got = _error(
        lambda: events.put_targets(
            Rule=rule,
            EventBusName=bus,
            Targets=[{"Id": _TARGET_ID, "Arn": queue_arn, "InputPath": over_limit}],
        )
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over_limit}' at 'targets.1.member.inputPath' "
        "failed to satisfy constraint: Member must have length less than or equal to 256",
    ), f"a 257-character InputPath gave {got!r}"

    stored = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [(t["Id"], t.get("InputPath")) for t in stored] == [(_TARGET_ID, at_limit)], (
        f"after the refused update the rule lists {len(stored)} target(s) with InputPath lengths "
        f"{[len(t.get('InputPath') or '') for t in stored]!r}, expected one of 256"
    )

    # Routing is already live, so one event must arrive through the unchanged 256-character path.
    _, again = _await_marker(sqs, events, queue_url, bus, source, resend=False)
    assert set(again) == {"marker"}, f"the second delivered body has keys {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
