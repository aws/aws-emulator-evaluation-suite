"""update-event-bus-moves-between-owned-and-customer-keys-and-keeps-delivering."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-bus-moves-between-owned-and-customer-keys-and-keeps-delivering"
GROUP = "bus-encryption"
SERVICES = ["eventbridgev2", "kms"]

_KEY_ACTIONS = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext",
                "kms:ReEncryptFrom", "kms:ReEncryptTo"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _create_key(ctx, kms, bus_name: str) -> str:
    """A symmetric key whose policy lets EventBridge use it for this one bus name."""
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdmin", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "EventBridgeForThisBus", "Effect": "Allow",
         "Principal": {"Service": "events.amazonaws.com"},
         "Action": _KEY_ACTIONS, "Resource": "*",
         "Condition": {"StringLike": {
             "kms:EncryptionContext:aws:events:event-busv2:arn":
                 f"arn:aws:events:{ctx.region}:{ctx.account}:event-busv2/{bus_name}/*"}}},
    ]}
    meta = kms.create_key(Description=f"sim2real {CHECK}", Policy=json.dumps(policy),
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_arn = meta["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey returned an unexpected key ARN shape: {key_arn!r}"
    return key_arn


def _delete_bus(ctx, ebv2, bus_arn: str) -> None:
    """Delete the bus once its subscriber is gone, then wait until it no longer describes."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(30.0, min(240.0, left - 30.0))
    end = time.monotonic() + cap
    pause = 1.0
    for _ in range(10):
        try:
            ebv2.delete_event_bus(EventBusArn=bus_arn)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ResourceInUseException", "InvalidStateException") or \
                    time.monotonic() > end:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    while True:
        try:
            ebv2.describe_event_bus(EventBusArn=bus_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"event bus still describes {cap:.0f}s after DeleteEventBus")
        time.sleep(2)


def _wait_active(ctx, ebv2, bus_arn: str, settled=lambda bus: True) -> dict:
    """Poll DescribeEventBus until the bus is ACTIVE and ``settled`` holds; a failed state raises."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(10.0, min(180.0, left - 120.0))
    end = time.monotonic() + cap
    while True:
        bus = ebv2.describe_event_bus(EventBusArn=bus_arn)
        if bus["State"] == "ACTIVE" and settled(bus):
            return bus
        if bus["State"] in ("CREATE_FAILED", "UPDATE_FAILED"):
            raise AssertionError(f"bus reached {bus['State']!r}: {bus.get('StateReason')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"bus stayed {bus['State']!r} with encryption "
                                 f"{bus.get('EncryptionConfiguration')!r} for {cap:.0f}s")
        time.sleep(2)


def _queue_with_role(ctx, sqs, iam) -> tuple[str, str, str]:
    """A queue EventBridge may send to, and a role it assumes to do so."""
    q_name = ctx.unique_name("sim2real-xsvc-ebkq-")
    url = sqs.create_queue(QueueName=q_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(q_name)}", url), (
        f"CreateQueue returned an unexpected queue URL shape: {url!r}")
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(q_name)}",
                        q_arn), f"GetQueueAttributes returned an unexpected queue ARN: {q_arn!r}"
    role = ctx.unique_name("sim2real-xsvc-ebkr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an unexpected role ARN shape: {role_arn!r}")
    iam.put_role_policy(RoleName=role, PolicyName="deliver", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": q_arn}]}))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r,
                                                                   PolicyName="deliver"),
                             "NoSuchEntity"))
    return url, q_arn, role_arn


def _deliver(ctx, ebv2, sqs, bus_arn: str, queue_url: str, source: str, marker: str) -> dict:
    """Publish one marked event (again every 15 s) until the queue hands it over."""
    left = ctx.time_left()
    cap = 150.0 if left is None else max(20.0, min(150.0, left - 90.0))
    end = time.monotonic() + cap
    next_put = 0.0
    while time.monotonic() < end:
        if time.monotonic() >= next_put:
            put = ebv2.put_events(EventBusArn=bus_arn, Entries=[{
                "Source": source, "DetailType": "key-transition",
                "Detail": json.dumps({"marker": marker})}])
            assert put["FailedEntryCount"] == 0, f"PutEvents refused the entry: {put['Entries']!r}"
            next_put = time.monotonic() + 15.0
        for msg in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=5).get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            body = json.loads(msg["Body"])
            if isinstance(body.get("detail"), dict) and body["detail"].get("marker") == marker:
                return body
    raise AssertionError(f"event {marker!r} never reached the queue within {cap:.0f}s")


@tags("axis:happy-path", "cap:c5", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateEventBus moves a bus from the AWS owned key to a customer managed key, on to another
    one and back (an empty EncryptionConfiguration); DescribeEventBus names the key in force after
    each move and the bus delivers a published event to its subscriber at every step.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-encryption.html
    """
    ebv2 = ctx.client("eventbridgev2")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    bus_name = ctx.unique_name("sim2real-xsvc-ebkbus-")
    first_key = _create_key(ctx, kms, bus_name)
    second_key = _create_key(ctx, kms, bus_name)

    created = ebv2.create_event_bus(Name=bus_name,
                                    ClientToken=ctx.unique_name("sim2real-tok-"),
                                    Tags={"sim2real": CHECK})
    bus_arn = created["EventBusArn"]
    ctx.on_cleanup(lambda a=bus_arn: _delete_bus(ctx, ebv2, a))
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-busv2/"
                        rf"{re.escape(bus_name)}/[a-z0-9]{{25}}", bus_arn), (
        f"CreateEventBus returned an unexpected bus ARN shape: {bus_arn!r}")
    owned = _wait_active(ctx, ebv2, bus_arn)
    assert "EncryptionConfiguration" not in owned, (
        f"a bus on the AWS owned key described an EncryptionConfiguration: "
        f"{owned.get('EncryptionConfiguration')!r}")

    queue_url, queue_arn, role_arn = _queue_with_role(ctx, sqs, iam)
    sub_name = ctx.unique_name("sim2real-xsvc-ebksub-")
    sub = ebv2.create_subscriber(
        Name=sub_name, EventBusArn=bus_arn,
        ClientToken=ctx.unique_name("sim2real-tok-"), Tags={"sim2real": CHECK},
        InvokeConfiguration={"RoleArn": role_arn, "TargetArn": queue_arn, "SqsParameters": {}})
    sub_arn = sub["SubscriberArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: ebv2.delete_subscriber(SubscriberArn=s),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:subscriber/"
                        rf"{re.escape(sub_name)}/[a-z0-9]{{25}}", sub_arn), (
        f"CreateSubscriber returned an unexpected subscriber ARN shape: {sub_arn!r}")

    source = ctx.unique_name("sim2real.keys.")
    steps = [("owned-start", None), ("first-key", first_key), ("second-key", second_key),
             ("owned-again", "")]
    for label, key in steps:
        if key is not None:
            config = {"KmsKeyIdentifier": key} if key else {}
            ebv2.update_event_bus(EventBusArn=bus_arn, EncryptionConfiguration=config)
            bus = _wait_active(ctx, ebv2, bus_arn,
                               lambda b, c=config: b.get("EncryptionConfiguration", {}) == c)
            if key:
                assert bus.get("EncryptionConfiguration") == {"KmsKeyIdentifier": key}, (
                    f"after moving to the {label} the bus described "
                    f"{bus.get('EncryptionConfiguration')!r}, expected that key's ARN")
            else:
                assert "EncryptionConfiguration" not in bus, (
                    f"after an empty EncryptionConfiguration the bus still described "
                    f"{bus['EncryptionConfiguration']!r}, expected none for the AWS owned key")
        marker = ctx.unique_name(f"{label}-")
        envelope = _deliver(ctx, ebv2, sqs, bus_arn, queue_url, source, marker)
        assert envelope["source"] == source and envelope["detail-type"] == "key-transition", (
            f"the {label} event arrived as source={envelope.get('source')!r} "
            f"detail-type={envelope.get('detail-type')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
