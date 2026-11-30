"""create-event-bus-by-an-alias-of-an-rsa-key-rejected-until-the-alias-points-at-a-symmetric-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-by-an-alias-of-an-rsa-key-rejected-until-the-alias-points-at-a-symmetric-key"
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


def _undo(fn, *missing: str):
    def runner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return runner


def _grant_events(account: str) -> str:
    """The account manages the key and EventBridge may describe it and use it for its data keys."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Manage", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "EventBusUse", "Effect": "Allow",
             "Principal": {"Service": "events.amazonaws.com"},
             "Action": ["kms:DescribeKey", "kms:GenerateDataKey", "kms:Decrypt"],
             "Resource": "*"},
        ],
    })


def _key(ctx, kms, spec: str) -> str:
    """A key id of ``spec``, its seven-day deletion scheduled by a cleanup that runs last."""
    kid = kms.create_key(
        Description="sim2real-xsvc-alias-bus-key",
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=_grant_events(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    _on_cleanup(ctx, _undo(lambda k=kid: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7),
                         "NotFoundException"))
    return kid


def _bus_away(ctx, events, name: str) -> None:
    """Delete the bus and wait until DescribeEventBus no longer finds it."""
    _undo(lambda: events.delete_event_bus(Name=name), "ResourceNotFoundException")()
    end = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 5.0))
    while True:
        try:
            events.describe_event_bus(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"event bus {name!r} is still described after its delete")
        time.sleep(1.0)


def _await_alias(ctx, kms, alias: str, want: str) -> None:
    """Poll DescribeKey on ``alias`` until it resolves to key ``want``; a new alias may lag."""
    end = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 20.0))
    seen = None
    while True:
        try:
            seen = kms.describe_key(KeyId=alias)["KeyMetadata"]["KeyId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if seen == want:
            return
        if time.monotonic() > end:
            state = "a different key" if seen else "nothing"
            raise AssertionError(f"alias resolves to {state}, not the expected key")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EventBridge resolves a key alias before it checks the key type: a bus named by an alias of
    an RSA key is refused and not created; once the alias names a symmetric key, the same call
    creates the bus, which reports the alias by its ARN.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-encryption-at-rest-key-options.html
    """
    _FAILED_TEARDOWNS.clear()
    events = ctx.client("events")
    kms = ctx.client("kms")

    rsa = _key(ctx, kms, "RSA_2048")
    symmetric = _key(ctx, kms, "SYMMETRIC_DEFAULT")
    alias = "alias/" + ctx.unique_name("sim2real-xsvc-busalias-")
    kms.create_alias(AliasName=alias, TargetKeyId=rsa)
    _on_cleanup(ctx, _undo(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))
    _await_alias(ctx, kms, alias, rsa)
    alias_arn = next(
        a["AliasArn"] for page in kms.get_paginator("list_aliases").paginate(KeyId=rsa)
        for a in page["Aliases"] if a["AliasName"] == alias)

    bus = ctx.unique_name("sim2real-xsvc-aliasbus-")
    _on_cleanup(ctx, lambda: _bus_away(ctx, events, bus))
    try:
        made = events.create_event_bus(
            Name=bus, KmsKeyIdentifier=alias, Tags=[{"Key": "sim2real", "Value": CHECK}])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"CreateEventBus accepted an alias of an RSA key: {made!r}")
    expected = (
        "ValidationException",
        f"Parameter {alias_arn} is not valid. Reason: Specified KMS Key is not symmetric.",
    )
    assert got == expected, f"CreateEventBus by an RSA key's alias gave {got!r}, expected {expected!r}"
    try:
        leftover = events.describe_event_bus(Name=bus)
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the refused bus exists: {leftover!r}")
    assert absent == ("ResourceNotFoundException", f"Event bus {bus} does not exist."), (
        f"DescribeEventBus of the refused bus gave {absent!r}")

    # KMS does not move an alias between key specs, so the name is re-created on the symmetric key.
    kms.delete_alias(AliasName=alias)
    kms.create_alias(AliasName=alias, TargetKeyId=symmetric)
    _await_alias(ctx, kms, alias, symmetric)

    events.create_event_bus(Name=bus, KmsKeyIdentifier=alias, Tags=[{"Key": "sim2real", "Value": CHECK}])
    reborn_arn = next(
        a["AliasArn"] for page in kms.get_paginator("list_aliases").paginate(KeyId=symmetric)
        for a in page["Aliases"] if a["AliasName"] == alias)
    reported = events.describe_event_bus(Name=bus).get("KmsKeyIdentifier")
    assert reported == reborn_arn, (
        f"the bus must report the alias by its ARN; got {'another value' if reported else 'no key'}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
