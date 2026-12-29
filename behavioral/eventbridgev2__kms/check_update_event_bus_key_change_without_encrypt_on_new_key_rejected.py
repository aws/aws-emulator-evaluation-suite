"""update-event-bus-key-change-without-encrypt-on-new-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-bus-key-change-without-encrypt-on-new-key-rejected"
GROUP = "bus-encryption"
SERVICES = ["eventbridgev2", "kms"]

_SETTLE_S = 180.0
_EXPECTED_CODE = "AccessDeniedException"
_EXPECTED_MESSAGE = "KMS_ACCESS_DENIED: The caller is not authorized to use the event bus's KMS key."


def _policy(ctx, partition: str, bus_name: str, *, deny_encrypt_via_bus: bool) -> str:
    """Account administration and the bus's service grant; optionally a Deny on the account's
    own principals using kms:Encrypt through EventBridge."""
    statements = [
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
    ]
    if deny_encrypt_via_bus:
        statements.append({
            "Sid": "NoCallerEncryptThroughBus", "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "kms:Encrypt", "Resource": "*",
            "Condition": {"StringEquals": {"kms:ViaService": f"events.{ctx.region}.amazonaws.com"}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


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
    """Changing a bus's key is refused when the caller may not use kms:Encrypt on the new key
    through EventBridge; the bus keeps its key, and the same change succeeds once allowed.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-encryption.html
    """
    ebv2 = ctx.client("eventbridgev2")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bus_name = ctx.unique_name("ebv2-rekey-")

    current_key = _new_key(ctx, kms, partition, _policy(ctx, partition, bus_name, deny_encrypt_via_bus=False))
    next_key = _new_key(ctx, kms, partition, _policy(ctx, partition, bus_name, deny_encrypt_via_bus=True))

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

    def change_key():
        return ebv2.update_event_bus(
            EventBusArn=bus_arn, EncryptionConfiguration={"KmsKeyIdentifier": next_key})

    code, message = _refusal(change_key)
    assert code == _EXPECTED_CODE, f"refused key change answered {code!r}: {message!r}"
    assert message == _EXPECTED_MESSAGE, f"refused key change said {message!r}"

    unchanged = _settled(ebv2, bus_arn, lambda d: True)
    assert _key_of(unchanged) == current_key, (
        f"a refused key change left the bus on {_key_of(unchanged)!r}, not its current key"
    )

    kms.put_key_policy(KeyId=next_key, PolicyName="default",
                       Policy=_policy(ctx, partition, bus_name, deny_encrypt_via_bus=False))
    # A key-policy change reaches EventBridge's authorization check after a short delay.
    for attempt in range(8):
        try:
            change_key()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _EXPECTED_CODE or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    _settled(ebv2, bus_arn, lambda d: _key_of(d) == next_key)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
