"""describe-event-bus-names-only-a-customer-key-and-update-without-it-keeps-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-event-bus-names-only-a-customer-key-and-update-without-it-keeps-it"
GROUP = "bus-encryption"
SERVICES = ["eventbridgev2", "kms"]


def _schedule_deletion(kms, key_arn: str) -> None:
    """Schedule the key for deletion; a key already pending deletion counts as done."""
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


def _gone(ctx, ebv2, bus_arn: str) -> None:
    """DeleteEventBus, then poll until DescribeEventBus reports it missing."""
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
            raise AssertionError(f"bus still described {cap:.0f}s after its delete")
        time.sleep(2)


def _active(ctx, ebv2, bus_arn: str, settled=lambda seen: True) -> dict:
    """The bus's description once it is ACTIVE and ``settled`` holds; a failed state raises."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(10.0, min(180.0, left - 90.0))
    end = time.monotonic() + cap
    while True:
        seen = ebv2.describe_event_bus(EventBusArn=bus_arn)
        if seen["State"] == "ACTIVE" and settled(seen):
            return seen
        if seen["State"] in ("CREATE_FAILED", "UPDATE_FAILED"):
            raise AssertionError(f"bus reached {seen['State']!r}: {seen.get('StateReason')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"bus held {seen['State']!r} with description "
                                 f"{seen.get('Description')!r} for {cap:.0f}s")
        time.sleep(2)


def _assert_bus_arn(ctx, name: str, arn: str) -> None:
    """A CreateEventBus ARN names this Region, account and bus name."""
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-busv2/"
                        rf"{re.escape(name)}/[a-z0-9]{{25}}", arn), (
        f"CreateEventBus answered an unexpected bus ARN shape: {arn!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bus on the AWS owned key answers CreateEventBus and DescribeEventBus with no
    EncryptionConfiguration; one on a customer managed key describes that key's ARN, and an
    UpdateEventBus that omits EncryptionConfiguration changes the description but keeps the key.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-encryption.html
    """
    ebv2 = ctx.client("eventbridgev2")
    kms = ctx.client("kms")

    keyed_name = ctx.unique_name("sim2real-xsvc-ebkdk-")
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "Owner", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "Events", "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
         "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:ReEncryptFrom", "kms:ReEncryptTo"],
         "Resource": "*",
         "Condition": {"StringLike": {
             "kms:EncryptionContext:aws:events:event-busv2:arn":
                 f"arn:aws:events:{ctx.region}:{ctx.account}:event-busv2/{keyed_name}/*"}}}]}
    key_arn = kms.create_key(Description=f"sim2real {CHECK}", Policy=json.dumps(policy),
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _schedule_deletion(kms, key_arn))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey answered an unexpected ARN shape: {key_arn!r}"

    owned_name = ctx.unique_name("sim2real-xsvc-ebkdo-")
    owned = ebv2.create_event_bus(Name=owned_name,
                                  ClientToken=ctx.unique_name("sim2real-tok-"),
                                  Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda a=owned["EventBusArn"]: _gone(ctx, ebv2, a))
    _assert_bus_arn(ctx, owned_name, owned["EventBusArn"])
    assert "EncryptionConfiguration" not in owned, (
        f"CreateEventBus on the AWS owned key answered EncryptionConfiguration "
        f"{owned['EncryptionConfiguration']!r}")
    owned_seen = _active(ctx, ebv2, owned["EventBusArn"])
    assert "EncryptionConfiguration" not in owned_seen, (
        f"DescribeEventBus on the AWS owned key answered EncryptionConfiguration "
        f"{owned_seen['EncryptionConfiguration']!r}")

    keyed = ebv2.create_event_bus(Name=keyed_name, ClientToken=ctx.unique_name("sim2real-tok-"),
                                  Tags={"sim2real": CHECK}, Description="before",
                                  EncryptionConfiguration={"KmsKeyIdentifier": key_arn})
    keyed_arn = keyed["EventBusArn"]
    ctx.on_cleanup(lambda: _gone(ctx, ebv2, keyed_arn))
    _assert_bus_arn(ctx, keyed_name, keyed_arn)
    keyed_seen = _active(ctx, ebv2, keyed_arn)
    assert keyed_seen.get("EncryptionConfiguration") == {"KmsKeyIdentifier": key_arn}, (
        f"DescribeEventBus on the customer managed key bus answered "
        f"{keyed_seen.get('EncryptionConfiguration')!r}, expected the key's ARN")

    ebv2.update_event_bus(EventBusArn=keyed_arn, Description="after")
    after = _active(ctx, ebv2, keyed_arn, lambda seen: seen.get("Description") == "after")
    assert after.get("EncryptionConfiguration") == {"KmsKeyIdentifier": key_arn}, (
        f"an update without EncryptionConfiguration left {after.get('EncryptionConfiguration')!r},"
        f" expected the key to stay")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
