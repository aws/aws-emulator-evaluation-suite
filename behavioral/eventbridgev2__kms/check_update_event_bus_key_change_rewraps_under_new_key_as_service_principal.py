"""update-event-bus-key-change-rewraps-under-new-key-as-service-principal."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-bus-key-change-rewraps-under-new-key-as-service-principal"
GROUP = "bus-encryption"
SERVICES = ["eventbridgev2", "kms"]

_SETTLE_S = 180.0
_HISTORY_WAIT_S = 900.0
_CONTEXT_KEY = "aws:events:event-busv2:arn"


def _key_policy(ctx, partition: str, bus_name: str) -> str:
    """Account administration and the bus's service-principal grant."""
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
             f"kms:EncryptionContext:{_CONTEXT_KEY}":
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


def _event_time(record: dict) -> datetime.datetime:
    return datetime.datetime.strptime(record["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc)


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


def _key_of(described: dict):
    return described.get("EncryptionConfiguration", {}).get("KmsKeyIdentifier")


def _service_uses(ct, key_arn: str, since: datetime.datetime) -> list[dict]:
    """KMS records on ``key_arn`` since ``since`` that the EventBridge service principal made."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": key_arn}],
        StartTime=since)
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            who = record.get("userIdentity", {})
            if who.get("type") == "AWSService" and who.get("invokedBy") == "events.amazonaws.com":
                found.append(record)
    return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a bus's customer managed key is changed, EventBridge, as events.amazonaws.com, calls
    kms:Encrypt on the new key under the bus's encryption context, no earlier than the update.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-encryption.html
    """
    ebv2 = ctx.client("eventbridgev2")
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bus_name = ctx.unique_name("ebv2-wrap-")

    first_key = _new_key(ctx, kms, partition, _key_policy(ctx, partition, bus_name))
    second_key = _new_key(ctx, kms, partition, _key_policy(ctx, partition, bus_name))

    bus_arn = ebv2.create_event_bus(
        Name=bus_name, EncryptionConfiguration={"KmsKeyIdentifier": first_key},
        ClientToken=ctx.unique_name("tok-"), Tags={"check": CHECK},
    )["EventBusArn"]
    ctx.on_cleanup(lambda a=bus_arn: _delete_bus_and_wait(ebv2, a))
    bus_home = f"{re.escape(partition)}:events:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    _shaped(bus_arn, rf"arn:{bus_home}:event-busv2/{re.escape(bus_name)}/[a-z0-9]{{25}}",
            "arn:<partition>:events:<region>:<account>:event-busv2/<name>/<id>")
    _settled(ebv2, bus_arn, lambda d: _key_of(d) == first_key)

    # CloudTrail stamps whole seconds; a record from the update is stamped no earlier than this.
    requested = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    since = requested - datetime.timedelta(minutes=5)
    ebv2.update_event_bus(EventBusArn=bus_arn,
                          EncryptionConfiguration={"KmsKeyIdentifier": second_key})
    _settled(ebv2, bus_arn, lambda d: _key_of(d) == second_key)

    left = ctx.time_left()
    budget = _HISTORY_WAIT_S if left is None else max(30.0, min(_HISTORY_WAIT_S, left - 90.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        uses = _service_uses(ct, second_key, since)
        wraps = [u for u in uses if u.get("eventName") == "Encrypt"
                 and _event_time(u) >= requested]
        if wraps:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no service-principal Encrypt on the new key after the update in {budget:.0f}s; "
                f"service calls seen: {sorted(u.get('eventName') for u in uses)!r}"
            )
        # Event history lags by minutes: back off so the poll stays within its call budget.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    contexts = [(w.get("requestParameters") or {}).get("encryptionContext", {}) for w in wraps]
    bound = [c for c in contexts if c.get(_CONTEXT_KEY) == bus_arn]
    assert bound, (
        f"service-principal Encrypt records carry encryption contexts with keys "
        f"{[sorted(c) for c in contexts]!r}, none binding the bus ARN under {_CONTEXT_KEY!r}"
    )
    failed = [w.get("errorCode") for w in wraps if w.get("errorCode")]
    assert not failed, f"a re-wrap Encrypt on the new key failed: {failed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
