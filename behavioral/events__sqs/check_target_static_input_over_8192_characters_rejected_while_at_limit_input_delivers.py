"""target-static-input-over-8192-characters-rejected-while-at-limit-input-delivers."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-static-input-over-8192-characters-rejected-while-at-limit-input-delivers"
GROUP = "targets"
SERVICES = ["events", "sqs"]

_TARGET_ID = "static-input"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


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


def _document(token: str, size: int) -> str:
    """A JSON object of exactly ``size`` characters carrying ``token``."""
    shell = json.dumps({"token": token, "fill": ""})
    text = json.dumps({"token": token, "fill": "f" * (size - len(shell))})
    assert len(text) == size, f"built a {len(text)}-character document, wanted {size}"
    return text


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
    """A target's constant Input of exactly 8192 characters replaces the event byte for byte at
    the queue, while an 8193-character Input is refused and the stored Input is left unchanged.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-static-in-bus-")
    rule = ctx.unique_name("sim2real-static-in-rule-")
    source = f"sim2real.{rule}"
    labels = [{"Key": "sim2real", "Value": CHECK}]
    token = uuid.uuid4().hex
    fits = _document(token, 8192)
    too_big = _document(token, 8193)

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-static-in-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    events.create_event_bus(Name=bus, Tags=labels)
    ctx.on_cleanup(
        _teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException")
    )
    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [source]}),
        State="DISABLED",
        Tags=labels,
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
        )
    )
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})},
    )

    put = events.put_targets(
        Rule=rule, EventBusName=bus, Targets=[{"Id": _TARGET_ID, "Arn": queue_arn, "Input": fits}]
    )
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=[_TARGET_ID]),
            "ResourceNotFoundException",
        )
    )
    assert put.get("FailedEntryCount") == 0, f"the 8192-character Input failed: {put!r}"
    events.enable_rule(Name=rule, EventBusName=bus)

    # A new rule can miss its first events while routing goes live, so a bounded number are sent.
    body = None
    deadline = time.monotonic() + 120
    for _ in range(12):
        resp = events.put_events(
            Entries=[
                {
                    "EventBusName": bus,
                    "Source": source,
                    "DetailType": "static-input",
                    "Detail": json.dumps({"not": "forwarded"}),
                }
            ]
        )
        assert resp.get("FailedEntryCount") == 0, f"PutEvents reported a failed entry: {resp!r}"
        got = sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=10).get("Messages", [])
        if got:
            body = got[0]["Body"]
            break
        if time.monotonic() > deadline:
            break
    assert body is not None, "no message reached the queue from the enabled rule"
    assert body == fits, (
        f"the queue received {len(body)} characters, expected the 8192-character Input verbatim; "
        f"starts {body[:80]!r}"
    )

    refused = _refusal(
        lambda: events.put_targets(
            Rule=rule,
            EventBusName=bus,
            Targets=[{"Id": _TARGET_ID, "Arn": queue_arn, "Input": too_big}],
        )
    )
    assert refused == (
        "ValidationException",
        f"1 validation error detected: Value '{too_big}' at 'targets.1.member.input' "
        "failed to satisfy constraint: Member must have length less than or equal to 8192",
    ), f"an 8193-character Input gave code {refused[0]!r}, message starting {refused[1][:120]!r}"

    listed = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [(t["Id"], t.get("Input")) for t in listed] == [(_TARGET_ID, fits)], (
        f"after the refused update the rule lists {len(listed)} target(s) with Input lengths "
        f"{[len(t.get('Input') or '') for t in listed]!r}, expected one of 8192"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
