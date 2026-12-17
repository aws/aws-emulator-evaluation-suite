"""update-event-bus-to-missing-key-alias-rejected-and-bus-keeps-its-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-bus-to-missing-key-alias-rejected-and-bus-keeps-its-key"
GROUP = "bus-encryption"
SERVICES = ["events", "kms", "sqs"]

_SOURCE = "sim2real.realias-bus"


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


def _refused(fn) -> tuple[str, str]:
    """``fn``'s error code and message; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _once_alias_visible(call):
    """Run ``call``, retrying while a just-created KMS alias is not yet visible to EventBridge."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
        time.sleep(min(2 * 2**attempt, 15))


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


def _granted_key(ctx, kms, bus_arn: str) -> str:
    statements = [
        {
            "Sid": "AccountRoot",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "kms:*",
            "Resource": "*",
        },
        {
            "Sid": "EventsInThisAccount",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": ["kms:DescribeKey", "kms:GenerateDataKey", "kms:Decrypt"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        },
    ]
    arn = kms.create_key(
        Description=f"sim2real-xsvc-key-for-{bus_arn.rsplit('/', 1)[-1]}",
        Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda: _schedule_key_deletion_checked(kms, KeyId=arn, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return arn


def _remove_bus(events, bus: str) -> None:
    """DeleteEventBus, then read until the bus is gone so the key is released only afterwards."""
    try:
        events.delete_event_bus(Name=bus)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(15):
        try:
            events.describe_event_bus(Name=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"bus {bus} still exists after DeleteEventBus")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:eventing",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """UpdateEventBus naming a key alias that does not exist is refused and the bus keeps its key;
    once the alias exists the same update succeeds and the bus delivers under it.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_UpdateEventBus.html
    """
    events = ctx.client("events")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    bus_arn = f"arn:aws:events:{ctx.region}:{ctx.account}:event-bus/{bus}"
    key_arn = _granted_key(ctx, kms, bus_arn)
    events.create_event_bus(
        Name=bus, KmsKeyIdentifier=key_arn, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: _remove_bus(events, bus))

    alias = "alias/" + ctx.unique_name("sim2real-xsvc-realias-")
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"
    code, message = _refused(lambda: events.update_event_bus(Name=bus, KmsKeyIdentifier=alias))
    # Between the fixed prefix and suffix the message wraps KMS's own error, which varies per call.
    assert (
        code == "ValidationException"
        and message.startswith(f"Parameter Alias {alias_arn} is not found.")
        and message.endswith(" is not valid.")
    ), f"UpdateEventBus to a missing alias answered {(code, message)!r}"
    kept = events.describe_event_bus(Name=bus).get("KmsKeyIdentifier")
    assert kept == key_arn, f"after the refused update the bus reports key {kept!r}, not its own"

    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))
    _once_alias_visible(lambda: events.update_event_bus(Name=bus, KmsKeyIdentifier=alias))
    deadline = time.monotonic() + 60
    while True:
        now = events.describe_event_bus(Name=bus).get("KmsKeyIdentifier")
        if now == alias_arn:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"after the accepted update the bus reports {now!r}, not the alias")
        time.sleep(2)

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-realiasq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule = ctx.unique_name("sim2real-xsvc-realiasrule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps({"source": [_SOURCE]})
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )
    grant = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [grant]})},
    )
    events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
            "ResourceNotFoundException",
        )
    )

    token = ctx.unique_name("tok-")
    put = events.put_events(
        Entries=[
            {
                "EventBusName": bus,
                "Source": _SOURCE,
                "DetailType": "RealiasedBusProbe",
                "Detail": json.dumps({"token": token}),
            }
        ]
    )
    assert put["FailedEntryCount"] == 0, f"PutEvents on the re-aliased bus failed: {put['Entries']!r}"
    deadline = time.monotonic() + 120
    while True:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
            "Messages", []
        )
        if msgs:
            break
        if time.monotonic() > deadline:
            raise AssertionError("nothing reached the queue from the re-aliased bus within 120s")
    got = [json.loads(m["Body"]) for m in msgs]
    assert [(g["id"], g["detail"]) for g in got] == [
        (put["Entries"][0]["EventId"], {"token": token})
    ], f"the queue received {got!r}, expected exactly the event put on the bus"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
