"""update-event-bus-key-change-without-decrypt-on-current-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-bus-key-change-without-decrypt-on-current-key-rejected"
GROUP = "bus-encryption"
SERVICES = ["eventbridgev2", "kms"]

_SETTLE_S = 180.0
_DENIED = "AccessDeniedException"
_DENIED_MESSAGE = "KMS_ACCESS_DENIED: The caller is not authorized to use the event bus's KMS key."
_KEY_ACTIONS = ["kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext",
                "kms:ReEncryptFrom", "kms:ReEncryptTo"]


def _key_policy(ctx, partition: str, bus_name: str) -> str:
    """Account administration (delegating use to IAM) and the bus's service-principal grant."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdministers", "Effect": "Allow",
         "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "BusServiceUse", "Effect": "Allow",
         "Principal": {"Service": "events.amazonaws.com"},
         "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:ReEncryptFrom", "kms:ReEncryptTo"],
         "Resource": "*",
         "Condition": {"StringLike": {
             "kms:EncryptionContext:aws:events:event-busv2:arn":
                 f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-busv2/{bus_name}/*"}}},
    ]})


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _shaped(value: str, pattern: str, form: str) -> str:
    """``value`` when it fully matches ``pattern``; otherwise fail naming the documented ``form``."""
    assert re.fullmatch(pattern, value), f"returned identifier is not of the form {form}"
    return value


def _new_key(ctx, kms, partition: str, policy: str) -> str:
    arn = kms.create_key(
        Description="event bus encryption key", Policy=policy,
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=arn: _schedule_key_deletion(kms, k))
    home = f"{re.escape(partition)}:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    return _shaped(arn, rf"arn:{home}:key/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
                   "arn:<partition>:kms:<region>:<account>:key/<uuid>")


def _operator_policy(current_key: str, next_key: str, *, decrypt_current: bool) -> str:
    """Bus updates, every key action the change uses, and Decrypt on the current key only if asked."""
    decrypt_on = [next_key, current_key] if decrypt_current else [next_key]
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["events:DescribeEventBus", "events:UpdateEventBus"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": _KEY_ACTIONS, "Resource": [current_key, next_key]},
        {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": decrypt_on},
    ]})


def _delete_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="bus-operator")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _assume(ctx, sts, role_arn: str):
    """An eventbridgev2 client signed as ``role_arn``; a new role is assumable after a delay."""
    for attempt in range(8):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="bus-operator",
                                DurationSeconds=900)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    return ctx.client("eventbridgev2", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})


def _delete_bus_and_wait(ebv2, bus_arn: str) -> None:
    """Delete the bus (waiting out a transition) and return only once it no longer describes."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        try:
            ebv2.delete_event_bus(EventBusArn=bus_arn)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidStateException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    while True:
        try:
            state = ebv2.describe_event_bus(EventBusArn=bus_arn)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bus still described as {state!r} after its delete")
        time.sleep(2)


def _settled(ebv2, bus_arn: str, ready) -> dict:
    """Describe until the bus is ACTIVE and ``ready(described)`` holds; a failed state raises."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        described = ebv2.describe_event_bus(EventBusArn=bus_arn)
        state = described["State"]
        assert state not in ("CREATE_FAILED", "UPDATE_FAILED"), (
            f"bus reached {state!r}: {described.get('StateReason')!r}"
        )
        if state == "ACTIVE" and ready(described):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"bus never settled: last state {state!r}, read {described!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _key_of(described: dict):
    return described.get("EncryptionConfiguration", {}).get("KmsKeyIdentifier")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Changing a bus's key is refused when the caller lacks kms:Decrypt on the bus's current
    key, even with every permission on the new one; granting it lets the same change through.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-encryption.html
    """
    ebv2 = ctx.client("eventbridgev2")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    bus_name = ctx.unique_name("ebv2-dec-")
    role_name = ctx.unique_name("ebv2-op-")

    current_key = _new_key(ctx, kms, partition, _key_policy(ctx, partition, bus_name))
    next_key = _new_key(ctx, kms, partition, _key_policy(ctx, partition, bus_name))

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "check", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=role_name: _delete_role(iam, n))
    _shaped(role_arn, rf"arn:{re.escape(partition)}:iam::{re.escape(ctx.account)}:role/"
                      rf"{re.escape(role_name)}", "arn:<partition>:iam::<account>:role/<name>")
    iam.put_role_policy(RoleName=role_name, PolicyName="bus-operator",
                        PolicyDocument=_operator_policy(current_key, next_key,
                                                        decrypt_current=False))

    created = ebv2.create_event_bus(
        Name=bus_name, EncryptionConfiguration={"KmsKeyIdentifier": current_key},
        ClientToken=ctx.unique_name("tok-"), Tags={"check": CHECK},
    )
    bus_arn = created["EventBusArn"]
    ctx.on_cleanup(lambda a=bus_arn: _delete_bus_and_wait(ebv2, a))
    bus_home = f"{re.escape(partition)}:events:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    _shaped(bus_arn, rf"arn:{bus_home}:event-busv2/{re.escape(bus_name)}/[a-z0-9]{{25}}",
            "arn:<partition>:events:<region>:<account>:event-busv2/<name>/<id>")
    before = _settled(ebv2, bus_arn, lambda d: True)
    assert _key_of(before) == current_key, f"new bus reports key {_key_of(before)!r}"

    operator = _assume(ctx, sts, role_arn)
    # The role's inline policy reaches EventBridge as a unit: once a read passes, so does the rest.
    for attempt in range(8):
        try:
            operator.describe_event_bus(EventBusArn=bus_arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _DENIED or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))

    def change_key():
        return operator.update_event_bus(
            EventBusArn=bus_arn, EncryptionConfiguration={"KmsKeyIdentifier": next_key})

    code, message = _refusal(change_key)
    assert code == _DENIED, f"refused key change answered {code!r}: {message!r}"
    assert message == _DENIED_MESSAGE, f"refused key change said {message!r}"

    unchanged = _settled(ebv2, bus_arn, lambda d: True)
    assert _key_of(unchanged) == current_key, (
        f"a refused key change left the bus on {_key_of(unchanged)!r}, not its current key"
    )

    iam.put_role_policy(RoleName=role_name, PolicyName="bus-operator",
                        PolicyDocument=_operator_policy(current_key, next_key,
                                                        decrypt_current=True))
    # An updated role policy reaches EventBridge's authorization check after a short delay.
    for attempt in range(8):
        try:
            change_key()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _DENIED or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    _settled(ebv2, bus_arn, lambda d: _key_of(d) == next_key)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
