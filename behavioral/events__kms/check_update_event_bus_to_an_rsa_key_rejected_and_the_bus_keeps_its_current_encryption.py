"""update-event-bus-to-an-rsa-key-rejected-and-the-bus-keeps-its-current-encryption."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-bus-to-an-rsa-key-rejected-and-the-bus-keeps-its-current-encryption"
GROUP = "encryption"
SERVICES = ["events", "kms"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _policy_for(account: str) -> str:
    """Key policy: the account administers it, EventBridge describes it and derives data keys."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "EventsEncrypt", "Effect": "Allow",
             "Principal": {"Service": "events.amazonaws.com"},
             "Action": ["kms:DescribeKey", "kms:GenerateDataKey", "kms:Decrypt"],
             "Resource": "*"},
        ],
    })


def _guarded(undo, *gone_codes: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return call


def _new_key(ctx, kms, spec: str) -> str:
    arn = kms.create_key(
        Description="sim2real-xsvc-bus-update-key",
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=_policy_for(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _guarded(
        lambda k=arn: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7), "NotFoundException"))
    return arn


def _remove_bus(ctx, events, name: str) -> None:
    """Delete the bus, then read until it is gone before any key it used is retired."""
    _guarded(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException")()
    limit = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 5.0))
    while True:
        try:
            events.describe_event_bus(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"bus {name!r} still present after DeleteEventBus")
        time.sleep(1.0)


def _settled_key(ctx, events, name: str, want):
    """Poll DescribeEventBus until its KmsKeyIdentifier equals ``want`` (None: no key reported)."""
    limit = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 10.0))
    while True:
        seen = events.describe_event_bus(Name=name).get("KmsKeyIdentifier")
        if seen == want:
            return seen
        if time.monotonic() > limit:
            raise AssertionError(f"bus {name!r} reports key {seen!r}, expected {want!r}")
        time.sleep(1.0)


def _refused(fn) -> tuple[str, str]:
    """(code, message) of a call that must fail; success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateEventBus to an RSA key is refused as not symmetric and leaves the bus as it was, on
    the AWS owned key and later on a symmetric key; the symmetric key itself is accepted.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-encryption-at-rest-key-options.html
    """
    _FAILED_TEARDOWNS.clear()
    events = ctx.client("events")
    kms = ctx.client("kms")

    symmetric = _new_key(ctx, kms, "SYMMETRIC_DEFAULT")
    rsa = _new_key(ctx, kms, "RSA_3072")

    bus = ctx.unique_name("sim2real-xsvc-updbus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    _on_cleanup(ctx, lambda: _remove_bus(ctx, events, bus))
    first = events.describe_event_bus(Name=bus)
    assert "KmsKeyIdentifier" not in first, (
        f"a bus created without a key must report none; got {first.get('KmsKeyIdentifier')!r}")

    expected = (
        "ValidationException",
        f"Parameter {rsa} is not valid. Reason: Specified KMS Key is not symmetric.",
    )
    got = _refused(lambda: events.update_event_bus(Name=bus, KmsKeyIdentifier=rsa))
    assert got == expected, f"UpdateEventBus to an RSA key gave {got!r}, expected {expected!r}"
    kept = events.describe_event_bus(Name=bus)
    assert "KmsKeyIdentifier" not in kept, (
        f"the refused update must leave the AWS owned key; bus reports {kept.get('KmsKeyIdentifier')!r}")

    updated = events.update_event_bus(Name=bus, KmsKeyIdentifier=symmetric)
    assert updated.get("KmsKeyIdentifier") == symmetric, (
        f"UpdateEventBus to the symmetric key answered {updated.get('KmsKeyIdentifier')!r}")
    _settled_key(ctx, events, bus, symmetric)

    again = _refused(lambda: events.update_event_bus(Name=bus, KmsKeyIdentifier=rsa))
    assert again == expected, f"UpdateEventBus from a symmetric to an RSA key gave {again!r}"
    stays = _settled_key(ctx, events, bus, symmetric)
    assert stays == symmetric, f"the bus must keep its symmetric key after the refusal; got {stays!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
