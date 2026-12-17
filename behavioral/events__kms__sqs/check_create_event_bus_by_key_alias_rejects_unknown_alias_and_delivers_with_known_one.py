"""create-event-bus-by-key-alias-rejects-unknown-alias-and-delivers-with-known-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-by-key-alias-rejects-unknown-alias-and-delivers-with-known-one"
GROUP = "bus-encryption"
SERVICES = ["events", "kms", "sqs"]

_SOURCE = "sim2real.alias-bus"
_DETAIL_TYPE = "AliasKeyedBusProbe"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _after_alias_propagates(call):
    """``call()``, repeated with backoff while EventBridge cannot yet resolve a new alias."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
        time.sleep(min(2 * 2**attempt, 15))


def _key_policy(ctx, bus_arn: str) -> str:
    """Account administration, plus EventBridge use bound to this one bus by encryption context."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AccountAdministers",
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                    "Action": "kms:*",
                    "Resource": "*",
                },
                {
                    "Sid": "EventBridgeDescribes",
                    "Effect": "Allow",
                    "Principal": {"Service": "events.amazonaws.com"},
                    "Action": "kms:DescribeKey",
                    "Resource": "*",
                },
                {
                    "Sid": "EventBridgeEncryptsThisBus",
                    "Effect": "Allow",
                    "Principal": {"Service": "events.amazonaws.com"},
                    "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                    "Resource": "*",
                    "Condition": {
                        "StringEquals": {
                            "kms:EncryptionContext:aws:events:event-bus:arn": bus_arn,
                            "aws:SourceArn": bus_arn,
                        }
                    },
                },
            ],
        }
    )


def _receive(sqs, url: str) -> list:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    return got.get("Messages", [])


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
    """CreateEventBus refuses a KmsKeyIdentifier alias that names no key and creates no bus; the
    same call naming a real key's alias creates a bus that encrypts with it and delivers events.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_CreateEventBus.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-encryption-event-bus-cmkey.html
    """
    events = ctx.client("events")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    bus_arn = f"arn:aws:events:{ctx.region}:{ctx.account}:event-bus/{bus}"
    alias = f"alias/{ctx.unique_name('sim2real-xsvc-buskey-')}"

    key_arn = kms.create_key(
        Description="sim2real-xsvc-alias-bus-key",
        Policy=_key_policy(ctx, bus_arn),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda: _schedule_key_deletion_checked(kms, KeyId=key_arn, PendingWindowInDays=7),
            "NotFoundException",
        )
    )

    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    code, message = _refusal(
        lambda: events.create_event_bus(
            Name=bus, KmsKeyIdentifier=alias, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
    )
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"
    # Between the fixed prefix and suffix the message wraps KMS's own error, which varies per call.
    assert (
        code == "ValidationException"
        and message.startswith(f"Parameter Alias {alias_arn} is not found.")
        and message.endswith(" is not valid.")
    ), f"CreateEventBus naming an alias that names no key answered {(code, message)!r}"
    absent, detail = _refusal(lambda: events.describe_event_bus(Name=bus))
    assert (
        absent == "ResourceNotFoundException"
        and detail.startswith("Event bus ")
        and detail.endswith(" does not exist.")
    ), f"after the refused create DescribeEventBus answered {(absent, detail)!r}"

    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    created = _after_alias_propagates(
        lambda: events.create_event_bus(
            Name=bus, KmsKeyIdentifier=alias, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
    )
    assert created["EventBusArn"] == bus_arn, (
        f"CreateEventBus returned an ARN of an unexpected shape: {created['EventBusArn']!r}"
    )
    described = events.describe_event_bus(Name=bus)
    assert described.get("KmsKeyIdentifier") == alias_arn, (
        f"DescribeEventBus reports KmsKeyIdentifier {described.get('KmsKeyIdentifier')!r}, "
        "expected the alias ARN of the alias name the bus was created with"
    )

    queue = ctx.unique_name("sim2real-xsvc-busq-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule = ctx.unique_name("sim2real-xsvc-busrule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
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
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["queue"]),
            "ResourceNotFoundException",
        )
    )

    marker = ctx.unique_name("evt-")
    sent = events.put_events(
        Entries=[
            {
                "EventBusName": bus,
                "Source": _SOURCE,
                "DetailType": _DETAIL_TYPE,
                "Detail": json.dumps({"marker": marker}),
            }
        ]
    )
    assert sent["FailedEntryCount"] == 0, f"PutEvents on the alias-keyed bus failed: {sent['Entries']!r}"
    event_id = sent["Entries"][0]["EventId"]

    deadline = time.monotonic() + 120
    delivered = []
    while not delivered:
        delivered = [json.loads(m["Body"]) for m in _receive(sqs, url)]
        if not delivered and time.monotonic() > deadline:
            raise AssertionError("no event reached the queue from the alias-keyed bus within 120s")
    # Delivery is at least once: a redelivered copy carries the same event id.
    ids = {b.get("id") for b in delivered}
    assert len(ids) == 1, f"expected one delivered event, got {len(ids)} distinct ids: {delivered!r}"
    body = delivered[0]
    assert (body["id"], body["source"], body["detail-type"], body["detail"]) == (
        event_id,
        _SOURCE,
        _DETAIL_TYPE,
        {"marker": marker},
    ), f"the delivered event does not match the one put on the bus: {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
