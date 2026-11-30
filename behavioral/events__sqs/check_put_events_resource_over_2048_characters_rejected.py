"""put-events-resource-over-2048-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-resource-over-2048-characters-rejected"
GROUP = "put-events-limits"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.resource.bounds"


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


def _drain(sqs, url: str) -> list[dict]:
    """One long-poll receive, deleting and returning the parsed event bodies."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    bodies = []
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        bodies.append(json.loads(m["Body"]))
    return bodies


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:eventing",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A Resources entry of 2049 characters fails PutEvents and nothing is routed, while an entry of
    exactly 2048 characters and an empty one are accepted and reach the target unchanged.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-res-")
    rule = ctx.unique_name("sim2real-xsvc-res-rule-")
    queue = ctx.unique_name("sim2real-xsvc-res-q-")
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
    sqs.set_queue_attributes(
        QueueUrl=url,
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
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
            "ResourceNotFoundException",
        )
    )
    put = events.put_targets(
        Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}]
    )
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"

    too_long = "r" * 2049
    refused_tag = ctx.unique_name("over-")
    code, message = _refusal(
        lambda: events.put_events(
            Entries=[
                {
                    "Source": _SOURCE,
                    "DetailType": "bounds",
                    "Detail": json.dumps({"tag": refused_tag}),
                    "Resources": [too_long],
                    "EventBusName": bus,
                }
            ]
        )
    )
    expected = (
        f"1 validation error detected: Value '[{too_long}]' at 'entries.1.member.resources' "
        "failed to satisfy constraint: Member must satisfy constraint: "
        "[Member must have length less than or equal to 2048, "
        "Member must have length greater than or equal to 0]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a 2049-character resource gave {code!r} with message ending "
        f"{message[-220:]!r}, expected ValidationException ending {expected[-220:]!r}"
    )

    at_limit = "a" * 2048
    accepted_tag = ctx.unique_name("edge-")
    entry = {
        "Source": _SOURCE,
        "DetailType": "bounds",
        "Detail": json.dumps({"tag": accepted_tag}),
        "Resources": [at_limit, ""],
        "EventBusName": bus,
    }
    seen: list[dict] = []
    delivered = None
    # The new rule can take a few seconds to start matching; resend a bounded number of times.
    for _ in range(8):
        sent = events.put_events(Entries=[entry])
        assert sent["FailedEntryCount"] == 0, f"the 2048-character entry failed: {sent['Entries']!r}"
        deadline = time.monotonic() + 15
        while delivered is None and time.monotonic() < deadline:
            for ev in _drain(sqs, url):
                seen.append(ev)
                if ev["detail"].get("tag") == accepted_tag:
                    delivered = ev
        if delivered is not None:
            break
    assert delivered is not None, f"no accepted event arrived after 8 sends; saw {len(seen)} other(s)"
    assert delivered["resources"] == [at_limit, ""], (
        f"delivered resources have lengths {[len(r) for r in delivered['resources']]!r}, "
        "expected [2048, 0]"
    )
    # Delivery of the accepted event bounds the refused one, which was sent earlier on the same rule.
    refused_seen = [ev for ev in seen if ev["detail"].get("tag") == refused_tag]
    assert refused_seen == [], f"the refused event was routed {len(refused_seen)} time(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
