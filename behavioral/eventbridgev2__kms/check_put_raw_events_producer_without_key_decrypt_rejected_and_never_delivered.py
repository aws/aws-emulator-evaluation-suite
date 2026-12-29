"""put-raw-events-producer-without-key-decrypt-rejected-and-never-delivered."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-raw-events-producer-without-key-decrypt-rejected-and-never-delivered"
GROUP = "bus-encryption"
SERVICES = ["eventbridgev2", "kms"]

_KEY_DENIED = "KMS_ACCESS_DENIED: The caller is not authorized to use the event bus's KMS key."
_EVENTBRIDGE_KEY_USE = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext",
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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an answer instead raises, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected PutRawEvents to be refused, but it answered {answer!r}")


def _retire_key(kms, key_arn: str) -> None:
    """Schedule deletion after the bus is gone; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException" and \
                kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"] == "PendingDeletion":
            return
        raise


def _key_for(ctx, kms, bus_name: str) -> str:
    doc = {"Version": "2012-10-17", "Statement": [
        {"Sid": "Administer", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "BusUse", "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
         "Action": _EVENTBRIDGE_KEY_USE, "Resource": "*",
         "Condition": {"StringLike": {
             "kms:EncryptionContext:aws:events:event-busv2:arn":
                 f"arn:aws:events:{ctx.region}:{ctx.account}:event-busv2/{bus_name}/*"}}},
    ]}
    key_arn = kms.create_key(Description=f"sim2real {CHECK}", Policy=json.dumps(doc),
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey answered an unexpected ARN shape: {key_arn!r}"
    return key_arn


def _drop_bus(ctx, ebv2, bus_arn: str) -> None:
    """Delete the bus once its subscriber is gone and wait for it to stop describing."""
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
            raise AssertionError(f"bus still describes {cap:.0f}s after DeleteEventBus")
        time.sleep(2)


def _new_bus(ctx, ebv2, name: str, key_arn: str | None) -> str:
    """Create a bus (on ``key_arn`` when given) and return its ARN once it is ACTIVE."""
    extra = {"EncryptionConfiguration": {"KmsKeyIdentifier": key_arn}} if key_arn else {}
    arn = ebv2.create_event_bus(Name=name, ClientToken=ctx.unique_name("sim2real-tok-"),
                                Tags={"sim2real": CHECK}, **extra)["EventBusArn"]
    ctx.on_cleanup(lambda a=arn: _drop_bus(ctx, ebv2, a))
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-busv2/"
                        rf"{re.escape(name)}/[a-z0-9]{{25}}", arn), (
        f"CreateEventBus answered an unexpected bus ARN shape: {arn!r}")
    left = ctx.time_left()
    cap = 180.0 if left is None else max(10.0, min(180.0, left - 150.0))
    end = time.monotonic() + cap
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)
        if state["State"] == "ACTIVE":
            return arn
        if state["State"] == "CREATE_FAILED":
            raise AssertionError(f"bus {name} failed to create: {state.get('StateReason')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"bus {name} stayed {state['State']!r} for {cap:.0f}s")
        time.sleep(2)


def _first_use(fn):
    """Retry ``fn`` while a just-written IAM grant propagates: 10 tries at most, backing off."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException") \
                    or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _producer_policy(key_arn: str, with_decrypt: bool) -> str:
    """Every key action EventBridge checks but kms:Decrypt, which ``with_decrypt`` adds."""
    actions = ["kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext",
               "kms:ReEncryptFrom", "kms:ReEncryptTo"] + (["kms:Decrypt"] if with_decrypt else [])
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "events:*", "Resource": "*"},
        {"Effect": "Allow", "Action": actions, "Resource": key_arn}]})


def _raw(marker: str) -> dict:
    return {"Data": json.dumps({"m": marker}).encode(),
            "SystemMetadata": {"ContentType": "application/json"}}


def _bodies(sqs, queue_url: str) -> list[str]:
    """Message bodies one receive hands over; each message is deleted once read."""
    got = []
    for msg in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", []):
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        got.append(msg["Body"])
    return got


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRawEvents to a customer managed key bus is refused with AccessDeniedException for a producer
    holding every key action but kms:Decrypt, and the event is never delivered; the same producer
    publishes to an AWS owned key bus, and once granted kms:Decrypt its raw event is delivered.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-encryption.html
    """
    ebv2 = ctx.client("eventbridgev2")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    keyed_name = ctx.unique_name("sim2real-xsvc-ebkrk-")
    key_arn = _key_for(ctx, kms, keyed_name)
    keyed_bus = _new_bus(ctx, ebv2, keyed_name, key_arn)
    owned_bus = _new_bus(ctx, ebv2, ctx.unique_name("sim2real-xsvc-ebkro-"), None)

    queue_name = ctx.unique_name("sim2real-xsvc-ebkrq-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue_name)}", queue_url), (
        f"CreateQueue answered an unexpected queue URL shape: {queue_url!r}")
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"{re.escape(queue_name)}", queue_arn), (
        f"GetQueueAttributes answered an unexpected queue ARN shape: {queue_arn!r}")
    target_role = ctx.unique_name("sim2real-xsvc-ebkrt-")
    target_role_arn = iam.create_role(
        RoleName=target_role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=target_role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(target_role)}",
                        target_role_arn), (
        f"CreateRole answered an unexpected ARN: {target_role_arn!r}")
    iam.put_role_policy(RoleName=target_role, PolicyName="to-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=target_role,
                                                            PolicyName="to-queue"),
                             "NoSuchEntity"))
    for bus in (keyed_bus, owned_bus):
        sub_name = ctx.unique_name("sim2real-xsvc-ebkrs-")
        sub_arn = ebv2.create_subscriber(
            Name=sub_name, EventBusArn=bus,
            ClientToken=ctx.unique_name("sim2real-tok-"), Tags={"sim2real": CHECK},
            InvokeConfiguration={"RoleArn": target_role_arn, "TargetArn": queue_arn,
                                 "SqsParameters": {}})["SubscriberArn"]
        ctx.on_cleanup(_teardown(lambda s=sub_arn: ebv2.delete_subscriber(SubscriberArn=s),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:"
                            rf"subscriber/{re.escape(sub_name)}/[a-z0-9]{{25}}", sub_arn), (
            f"CreateSubscriber answered an unexpected ARN shape: {sub_arn!r}")

    producer = ctx.unique_name("sim2real-xsvc-ebkrp-")
    producer_arn = iam.create_role(
        RoleName=producer, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=producer), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(producer)}",
                        producer_arn), f"CreateRole answered an unexpected ARN: {producer_arn!r}"
    iam.put_role_policy(RoleName=producer, PolicyName="publish",
                        PolicyDocument=_producer_policy(key_arn, with_decrypt=False))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=producer,
                                                            PolicyName="publish"),
                             "NoSuchEntity"))
    creds = _first_use(lambda: sts.assume_role(RoleArn=producer_arn, RoleSessionName="producer",
                                               DurationSeconds=900))["Credentials"]
    as_producer = ctx.client("eventbridgev2", creds={
        "aws_access_key_id": creds["AccessKeyId"], "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})

    control_marker = ctx.unique_name("owned-")
    control = _first_use(lambda: as_producer.put_raw_events(
        EventBusArn=owned_bus, Entries=[_raw(control_marker)]))
    assert control["FailedEntryCount"] == 0, (
        f"the producer's publish to the AWS owned key bus failed: {control['Entries']!r}")

    refused_marker = ctx.unique_name("refused-")
    got = _refused(lambda: as_producer.put_raw_events(
        EventBusArn=keyed_bus, Entries=[_raw(refused_marker)]))
    assert got == ("AccessDeniedException", _KEY_DENIED), (
        f"PutRawEvents by a producer without kms:Decrypt answered {got!r}")

    iam.put_role_policy(RoleName=producer, PolicyName="publish",
                        PolicyDocument=_producer_policy(key_arn, with_decrypt=True))
    granted_marker = ctx.unique_name("granted-")
    started = time.monotonic()
    granted = _first_use(lambda: as_producer.put_raw_events(
        EventBusArn=keyed_bus, Entries=[_raw(granted_marker)]))
    assert granted["FailedEntryCount"] == 0, (
        f"the publish after kms:Decrypt was granted failed: {granted['Entries']!r}")

    left = ctx.time_left()
    cap = 150.0 if left is None else max(20.0, min(150.0, left - 120.0))
    bodies: list[str] = []
    while not all(any(m in b for b in bodies) for m in (control_marker, granted_marker)):
        if time.monotonic() - started > cap:
            raise AssertionError(f"within {cap:.0f}s the queue held {len(bodies)} message(s), "
                                 f"not both the owned-bus and granted raw events: {bodies!r}")
        bodies += _bodies(sqs, queue_url)
    latency = time.monotonic() - started
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        bodies += _bodies(sqs, queue_url)
    leaked = [b for b in bodies if refused_marker in b]
    assert leaked == [], f"the refused raw event was delivered anyway: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
