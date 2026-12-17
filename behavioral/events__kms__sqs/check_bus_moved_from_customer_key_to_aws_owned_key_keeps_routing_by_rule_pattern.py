"""bus-moved-from-customer-key-to-aws-owned-key-keeps-routing-by-rule-pattern."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bus-moved-from-customer-key-to-aws-owned-key-keeps-routing-by-rule-pattern"
GROUP = "bus-encryption"
SERVICES = ["events", "kms", "sqs"]

_SOURCE = "sim2real.rekeyed-bus"
_ROUTED = "RoutedProbe"
_FILTERED = "FilteredProbe"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _bus_key(ctx, kms, bus_arn: str) -> str:
    """A key EventBridge may use for this one bus, scheduled for deletion last."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Owner",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "BusUse",
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": ["kms:DescribeKey", "kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceArn": bus_arn}},
            },
        ],
    }
    arn = kms.create_key(
        Description="sim2real-xsvc-rekeyed-bus-key",
        Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda: _schedule_key_deletion_checked(kms, KeyId=arn, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return arn


def _delete_bus(events, bus: str) -> None:
    """Delete the bus and wait until it is gone, so its key outlives every use of it."""
    try:
        events.delete_event_bus(Name=bus)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 30
    while True:
        try:
            events.describe_event_bus(Name=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event bus {bus} still described 30s after DeleteEventBus")
        time.sleep(2)


def _put_pair(events, bus: str, marker: str) -> dict:
    """One PutEvents carrying a routed and a filtered event; returns detail-type to event id."""
    sent = events.put_events(
        Entries=[
            {
                "EventBusName": bus,
                "Source": _SOURCE,
                "DetailType": dt,
                "Detail": json.dumps({"marker": marker}),
            }
            for dt in (_ROUTED, _FILTERED)
        ]
    )
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"
    return {_ROUTED: sent["Entries"][0]["EventId"], _FILTERED: sent["Entries"][1]["EventId"]}


def _drain_marker(sqs, url: str, marker: str, budget_s: float) -> list:
    """Every delivered event carrying ``marker``, read until the routed one arrives and two more
    receives come back empty."""
    deadline = time.monotonic() + budget_s
    seen: list = []
    quiet = 0
    while quiet < 2:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
            "Messages", []
        )
        for m in msgs:
            body = json.loads(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if body.get("detail", {}).get("marker") == marker:
                seen.append(body)
        routed = any(b["detail-type"] == _ROUTED for b in seen)
        quiet = quiet + 1 if routed and not msgs else 0
        if not routed and time.monotonic() > deadline:
            raise AssertionError(f"the routed event with marker {marker!r} never arrived; saw {seen!r}")
    return seen


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:eventing",
    "concern:data-plane",
    "concern:representation",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """UpdateEventBus with an empty KmsKeyIdentifier moves a customer-key bus to the AWS owned key:
    the bus stops reporting a key, and its rule still delivers matching events and drops the rest.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-encryption-event-bus-cmkey.html
    """
    events = ctx.client("events")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    bus_arn = f"arn:aws:events:{ctx.region}:{ctx.account}:event-bus/{bus}"
    key_arn = _bus_key(ctx, kms, bus_arn)

    events.create_event_bus(
        Name=bus, KmsKeyIdentifier=key_arn, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: _delete_bus(events, bus))
    assert events.describe_event_bus(Name=bus).get("KmsKeyIdentifier") == key_arn, (
        "the new bus does not report the customer key it was created with"
    )

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-rekeyq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule = ctx.unique_name("sim2real-xsvc-rekeyrule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE], "detail-type": [_ROUTED]}),
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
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
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["q"]),
            "ResourceNotFoundException",
        )
    )

    before = ctx.unique_name("before-")
    ids = _put_pair(events, bus, before)
    seen = _drain_marker(sqs, url, before, 120)
    assert [(b["id"], b["detail-type"]) for b in seen] == [(ids[_ROUTED], _ROUTED)], (
        f"under the customer key the rule should deliver only the routed event, got {seen!r}"
    )

    events.update_event_bus(Name=bus, KmsKeyIdentifier="")
    deadline = time.monotonic() + 60
    while True:
        described = events.describe_event_bus(Name=bus)
        if "KmsKeyIdentifier" not in described:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"60s after the update the bus still reports {described['KmsKeyIdentifier']!r}"
            )
        time.sleep(2)

    after = ctx.unique_name("after-")
    ids = _put_pair(events, bus, after)
    seen = _drain_marker(sqs, url, after, 120)
    assert [(b["id"], b["detail-type"]) for b in seen] == [(ids[_ROUTED], _ROUTED)], (
        f"on the AWS owned key the rule should deliver only the routed event, got {seen!r}"
    )
    assert seen[0]["source"] == _SOURCE and seen[0]["resources"] == [], (
        f"the delivered event lost its envelope fields: {seen[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
