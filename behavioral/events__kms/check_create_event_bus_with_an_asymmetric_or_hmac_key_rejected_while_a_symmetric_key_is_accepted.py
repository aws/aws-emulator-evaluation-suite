"""create-event-bus-with-an-asymmetric-or-hmac-key-rejected-while-a-symmetric-key-is-accepted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-with-an-asymmetric-or-hmac-key-rejected-while-a-symmetric-key-is-accepted"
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


def _key_policy(account: str) -> str:
    """Owner administers the key; EventBridge may describe it and use it for data keys."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "EventBridgeUse", "Effect": "Allow",
             "Principal": {"Service": "events.amazonaws.com"},
             "Action": ["kms:DescribeKey", "kms:GenerateDataKey", "kms:Decrypt"],
             "Resource": "*"},
        ],
    })


def _make_key(ctx, kms, spec: str, usage: str) -> str:
    """A key of the given spec, scheduled for deletion by the last cleanup to run."""
    arn = kms.create_key(
        Description=f"sim2real-xsvc-{spec.lower()}-bus-key",
        KeySpec=spec,
        KeyUsage=usage,
        Policy=_key_policy(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _teardown(
        lambda a=arn: _schedule_key_deletion(kms, KeyId=a, PendingWindowInDays=7), "NotFoundException"))
    return arn


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_bus_and_wait(ctx, events, name: str) -> None:
    """Delete the bus and poll until it is gone, so its key is retired only afterwards."""
    try:
        events.delete_event_bus(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 5.0))
    while True:
        try:
            events.describe_event_bus(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event bus {name!r} still described after its delete")
        time.sleep(1.0)


def _refusal(ctx, events, name: str, key_arn: str) -> tuple[str, str]:
    """(code, message) of a CreateEventBus that must fail; a bus it creates anyway is deleted."""
    try:
        made = events.create_event_bus(
            Name=name, KmsKeyIdentifier=key_arn, Tags=[{"Key": "sim2real", "Value": CHECK}])
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    _on_cleanup(ctx, lambda n=name: _delete_bus_and_wait(ctx, events, n))
    raise AssertionError(f"CreateEventBus accepted a non-symmetric key: {made!r}")


def _not_found(events, name: str) -> tuple[str, str]:
    try:
        got = events.describe_event_bus(Name=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refused CreateEventBus left a bus behind: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EventBridge encrypts a bus only under a symmetric encryption key: CreateEventBus naming an
    RSA or an HMAC key is refused and creates nothing, while a symmetric key under the same policy
    is accepted and reported by DescribeEventBus.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-encryption-at-rest-key-options.html
    """
    _FAILED_TEARDOWNS.clear()
    events = ctx.client("events")
    kms = ctx.client("kms")

    symmetric = _make_key(ctx, kms, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT")
    rsa = _make_key(ctx, kms, "RSA_2048", "ENCRYPT_DECRYPT")
    hmac = _make_key(ctx, kms, "HMAC_256", "GENERATE_VERIFY_MAC")

    control = ctx.unique_name("sim2real-xsvc-symbus-")
    events.create_event_bus(
        Name=control, KmsKeyIdentifier=symmetric, Tags=[{"Key": "sim2real", "Value": CHECK}])
    _on_cleanup(ctx, lambda: _delete_bus_and_wait(ctx, events, control))
    described = events.describe_event_bus(Name=control)
    assert described.get("KmsKeyIdentifier") == symmetric, (
        f"the symmetric-key bus must report its key; got {described.get('KmsKeyIdentifier')!r}")

    for label, key_arn in (("RSA_2048", rsa), ("HMAC_256", hmac)):
        name = ctx.unique_name("sim2real-xsvc-asymbus-")
        got = _refusal(ctx, events, name, key_arn)
        expected = (
            "ValidationException",
            f"Parameter {key_arn} is not valid. Reason: Specified KMS Key is not symmetric.",
        )
        assert got == expected, f"CreateEventBus with a {label} key gave {got!r}, expected {expected!r}"
        gone = _not_found(events, name)
        assert gone == ("ResourceNotFoundException", f"Event bus {name} does not exist."), (
            f"the bus refused for its {label} key must not exist; DescribeEventBus gave {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
