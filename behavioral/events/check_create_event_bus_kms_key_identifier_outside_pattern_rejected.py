"""create-event-bus-kms-key-identifier-outside-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-kms-key-identifier-outside-pattern-rejected"
GROUP = "encryption"
SERVICES = ["events"]

# A key reference holding characters the identifier grammar excludes (a space and a '!').
_OFF_PATTERN = "alias/orders key!"


def _refusal(call):
    """(code, message) of a call expected to be refused; a success raises, quoting the result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _guarded(undo, *gone_codes):
    """Cleanup running ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _key_policy(account, bus_arn):
    """Root administers the key; EventBridge may use it only on behalf of the one bus."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "BusEncryptsEvents",
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": ["kms:DescribeKey", "kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceArn": bus_arn}},
            },
        ],
    })


def _drop_bus(events, name):
    """Delete the bus and wait until it no longer resolves, so its key outlives every use."""
    events.delete_event_bus(Name=name)
    for attempt in range(10):
        try:
            events.describe_event_bus(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the deleted event bus still resolved after the bounded wait")


def _bus_names(events, prefix):
    names = []
    kwargs = {"NamePrefix": prefix}
    while True:
        page = events.list_event_buses(**kwargs)
        names += [b["Name"] for b in page.get("EventBuses", [])]
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEventBus refuses a KmsKeyIdentifier outside ^[a-zA-Z0-9_\\-/:]*$ and creates no bus,
    while the same call naming a customer managed key by its ARN creates a bus reporting that key.
    """
    events = ctx.client("events")
    kms = ctx.client("kms")
    bus = ctx.unique_name("sim2real-kmspat-")
    refused_bus = ctx.unique_name("sim2real-kmspat-off-")
    bus_arn = f"arn:aws:events:{ctx.region}:{ctx.account}:event-bus/{bus}"

    key_arn = kms.create_key(
        Description="sim2real event bus key for the identifier grammar",
        Policy=_key_policy(ctx.account, bus_arn),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, after the bus that uses the key is gone.
    ctx.on_cleanup(_guarded(
        lambda k=key_arn: _schedule_key_deletion_checked(kms, KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))

    # Covers a wrongful accept: the refused name is deleted if it ever came to exist.
    ctx.on_cleanup(_guarded(lambda n=refused_bus: _drop_bus(events, n), "ResourceNotFoundException"))
    code, message = _refusal(
        lambda: events.create_event_bus(Name=refused_bus, KmsKeyIdentifier=_OFF_PATTERN,
                                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{_OFF_PATTERN}' at 'kmsKeyIdentifier' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: ^[a-zA-Z0-9_\\-/:]*$",
    )
    assert (code, message) == expected, f"off-pattern identifier gave {(code, message)!r}, expected {expected!r}"
    assert refused_bus not in _bus_names(events, refused_bus), (
        "the refused CreateEventBus left a bus listed under its name"
    )

    created = events.create_event_bus(Name=bus, KmsKeyIdentifier=key_arn,
                                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda n=bus: _drop_bus(events, n), "ResourceNotFoundException"))
    assert created["EventBusArn"] == bus_arn, (
        f"the accepted bus ARN has shape {created['EventBusArn'].split(':')[:5]!r}, not this bus's"
    )
    described = events.describe_event_bus(Name=bus)
    assert described.get("KmsKeyIdentifier") == key_arn, (
        "DescribeEventBus reported "
        f"{'no key' if not described.get('KmsKeyIdentifier') else 'a different key'} for the accepted bus"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
