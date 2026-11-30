"""input-paths-map-value-over-256-rejected-and-256-delivers."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-paths-map-value-over-256-rejected-and-256-delivers"
GROUP = "input-transformer"
SERVICES = ["events", "sqs"]

_PATH_MAX = 256
_HEAD = "$.detail."
# Detail keys sized so the JSON path naming them is exactly at, and one past, the limit.
_KEY_AT = "f" * (_PATH_MAX - len(_HEAD))
_KEY_OVER = "f" * (_PATH_MAX + 1 - len(_HEAD))
_SOURCE = "com.example.ledger"
_DETAIL_TYPE = "LedgerEntryPosted"


def _refusal(call):
    """(code, message) of a call expected to be refused; a success raises, quoting the result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _guarded(undo, *gone_codes):
    """Cleanup running ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _target_ids(events, rule, bus):
    ids = []
    kwargs = {"Rule": rule, "EventBusName": bus}
    while True:
        page = events.list_targets_by_rule(**kwargs)
        ids += [t["Id"] for t in page.get("Targets", [])]
        if not page.get("NextToken"):
            return sorted(ids)
        kwargs["NextToken"] = page["NextToken"]


def _drain_until(sqs, url, deadline_s):
    """Bodies received from ``url`` until the first non-empty batch or the deadline."""
    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10).get("Messages", [])
        if msgs:
            return [m["Body"] for m in msgs]
    raise AssertionError(f"no transformed event reached the queue within {deadline_s}s")


def _transformer(key):
    return {"InputPathsMap": {"amount": _HEAD + key}, "InputTemplate": '{"amount": <amount>}'}


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """PutTargets refuses an InputPathsMap path of 257 characters and adds no target, while a
    256-character path is accepted and extracts its detail field into what the queue receives.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-ipm-")
    rule = ctx.unique_name("sim2real-xsvc-ipm-rule-")
    queue = ctx.unique_name("sim2real-xsvc-ipm-q-")

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_guarded(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda n=bus: events.delete_event_bus(Name=n), "ResourceNotFoundException"))
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_guarded(lambda r=rule, b=bus: events.delete_rule(Name=r, EventBusName=b),
                            "ResourceNotFoundException"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})

    # Removing both ids also covers a target wrongly added by the refused call.
    ctx.on_cleanup(_guarded(
        lambda r=rule, b=bus: events.remove_targets(Rule=r, EventBusName=b, Ids=["at-limit", "over-limit"]),
        "ResourceNotFoundException",
    ))
    accepted = events.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "at-limit", "Arn": queue_arn, "InputTransformer": _transformer(_KEY_AT)},
    ])
    assert accepted["FailedEntryCount"] == 0, f"the 256-character path was not accepted: {accepted['FailedEntries']!r}"

    code, message = _refusal(lambda: events.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "over-limit", "Arn": queue_arn, "InputTransformer": _transformer(_KEY_OVER)},
    ]))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{{amount={_HEAD}{_KEY_OVER}}}' at "
        "'targets.1.member.inputTransformer.inputPathsMap' failed to satisfy constraint: Map value "
        f"must satisfy constraint: [Member must have length less than or equal to {_PATH_MAX}, "
        "Member must have length greater than or equal to 0]",
    )
    assert (code, message) == expected, f"257-character path gave {(code, message)!r}"

    remaining = _target_ids(events, rule, bus)
    assert remaining == ["at-limit"], f"targets after the refusal were {remaining!r}, expected only 'at-limit'"

    amount = f"amt-{uuid.uuid4().hex}"
    sent = events.put_events(Entries=[{
        "EventBusName": bus, "Source": _SOURCE, "DetailType": _DETAIL_TYPE,
        "Detail": json.dumps({_KEY_AT: amount, _KEY_OVER: "unused"}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"

    bodies = _drain_until(sqs, url, 120)
    decoded = [json.loads(b) for b in bodies]
    assert all(d == {"amount": amount} for d in decoded), (
        f"queue bodies were {decoded!r}, expected each to be the extracted field only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
