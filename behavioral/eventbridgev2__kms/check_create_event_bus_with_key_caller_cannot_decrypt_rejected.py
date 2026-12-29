"""create-event-bus-with-key-caller-cannot-decrypt-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-with-key-caller-cannot-decrypt-rejected"
GROUP = "bus-encryption"
SERVICES = ["eventbridgev2", "kms"]

_KEY_DENIED = "KMS_ACCESS_DENIED: The caller is not authorized to use the event bus's KMS key."
_SERVICE_ACTIONS = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:ReEncryptFrom", "kms:ReEncryptTo"]
_WITHOUT_DECRYPT = ["kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext",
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


def _refusal(fn, on_success) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success is handed to ``on_success``
    so its resource is cleaned up, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    on_success(result)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _bus_key(ctx, kms, bus_name: str) -> str:
    """A symmetric key the account administers and EventBridge may use for ``bus_name``."""
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdmin", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "EventBridgeService", "Effect": "Allow",
         "Principal": {"Service": "events.amazonaws.com"},
         "Action": _SERVICE_ACTIONS, "Resource": "*",
         "Condition": {"StringLike": {
             "kms:EncryptionContext:aws:events:event-busv2:arn":
                 f"arn:aws:events:{ctx.region}:{ctx.account}:event-busv2/{bus_name}/*"}}},
    ]}
    arn = kms.create_key(Description=f"sim2real {CHECK}", Policy=json.dumps(policy),
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=arn: _schedule_key_deletion(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        arn), f"CreateKey returned an unexpected key ARN shape: {arn!r}"
    return arn


def _remove_bus(ctx, ebv2, bus_arn: str) -> None:
    """Delete the bus and wait until DescribeEventBus no longer finds it."""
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
            if code != "InvalidStateException" or time.monotonic() > end:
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


def _settled(ctx, ebv2, bus_arn: str) -> dict:
    """DescribeEventBus once the bus has left CREATING; a failed create raises."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(10.0, min(180.0, left - 90.0))
    end = time.monotonic() + cap
    while True:
        bus = ebv2.describe_event_bus(EventBusArn=bus_arn)
        if bus["State"] == "ACTIVE":
            return bus
        if bus["State"] == "CREATE_FAILED":
            raise AssertionError(f"bus creation failed: {bus.get('StateReason')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"bus stayed {bus['State']!r} for {cap:.0f}s, never ACTIVE")
        time.sleep(2)


def _bus_arn_shaped(ctx, name: str, arn: str) -> None:
    """Assert a CreateEventBus ARN names this Region, account and bus name."""
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-busv2/"
                        rf"{re.escape(name)}/[a-z0-9]{{25}}", arn), (
        f"CreateEventBus returned an unexpected bus ARN shape: {arn!r}")


def _policy(key_arn: str, kms_actions: list[str]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "events:*", "Resource": "*"},
        {"Effect": "Allow", "Action": kms_actions, "Resource": key_arn}]})


def _retry_denied(fn, what: str):
    """Call ``fn`` until a just-written IAM grant takes effect: at most 10 tries, backing off."""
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
    raise AssertionError(f"{what} never succeeded")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateEventBus naming a customer managed key is refused with AccessDeniedException when the
    caller may not kms:Decrypt with that key, creates no bus, and succeeds once Decrypt is granted.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-encryption.html
    """
    ebv2 = ctx.client("eventbridgev2")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bus_name = ctx.unique_name("sim2real-xsvc-ebkc-")
    plain_name = ctx.unique_name("sim2real-xsvc-ebkp-")
    key_arn = _bus_key(ctx, kms, bus_name)

    role = ctx.unique_name("sim2real-xsvc-ebkcaller-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an unexpected role ARN shape: {role_arn!r}")
    iam.put_role_policy(RoleName=role, PolicyName="caller",
                        PolicyDocument=_policy(key_arn, _WITHOUT_DECRYPT))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="caller"),
                             "NoSuchEntity"))
    creds = _retry_denied(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="bus-creator",
                                                  DurationSeconds=900),
                          "assuming the caller role")["Credentials"]
    caller = ctx.client("eventbridgev2", creds={"aws_access_key_id": creds["AccessKeyId"],
                                                "aws_secret_access_key": creds["SecretAccessKey"],
                                                "aws_session_token": creds["SessionToken"]})

    # Positive control: the same caller creates a bus on the AWS owned key.
    plain = _retry_denied(lambda: caller.create_event_bus(
        Name=plain_name, ClientToken=ctx.unique_name("sim2real-tok-"), Tags={"sim2real": CHECK}),
        "CreateEventBus without a key")
    ctx.on_cleanup(lambda a=plain["EventBusArn"]: _remove_bus(ctx, ebv2, a))
    _bus_arn_shaped(ctx, plain_name, plain["EventBusArn"])
    _settled(ctx, ebv2, plain["EventBusArn"])

    token = ctx.unique_name("sim2real-tok-")
    request = {"Name": bus_name, "ClientToken": token, "Tags": {"sim2real": CHECK},
               "EncryptionConfiguration": {"KmsKeyIdentifier": key_arn}}
    got = _refusal(lambda: caller.create_event_bus(**request),
                   lambda r: ctx.on_cleanup(lambda a=r["EventBusArn"]: _remove_bus(ctx, ebv2, a)))
    assert got == ("AccessDeniedException", _KEY_DENIED), (
        f"CreateEventBus with a key the caller cannot decrypt with answered {got!r}")

    listed = [b["Name"] for page in ebv2.get_paginator("list_event_buses").paginate(
        NamePrefix=bus_name) for b in page["EventBuses"]]
    assert bus_name not in listed, f"the refused create left a bus behind: {listed!r}"

    iam.put_role_policy(RoleName=role, PolicyName="caller",
                        PolicyDocument=_policy(key_arn, _WITHOUT_DECRYPT + ["kms:Decrypt"]))
    made = _retry_denied(lambda: caller.create_event_bus(**request),
                         "CreateEventBus once kms:Decrypt is granted")
    ctx.on_cleanup(lambda a=made["EventBusArn"]: _remove_bus(ctx, ebv2, a))
    _bus_arn_shaped(ctx, bus_name, made["EventBusArn"])
    bus = _settled(ctx, ebv2, made["EventBusArn"])
    assert bus["Name"] == bus_name and bus.get("EncryptionConfiguration") == {
        "KmsKeyIdentifier": key_arn}, (
        f"the bus created after the grant described name={bus['Name']!r} "
        f"encryption={bus.get('EncryptionConfiguration')!r}, expected the requested key")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
