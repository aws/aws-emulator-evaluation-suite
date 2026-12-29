"""create-datastore-on-key-pending-deletion-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-datastore-on-key-pending-deletion-rejected"
GROUP = "sse_kms"
SERVICES = ["kms", "medical-imaging"]

_TAG = "kms-pending-key-datastore"
_REFUSAL = (
    "ValidationException",
    "The provided KMS key for datastore is disabled or in an invalid state.",
)
_MISSING = ("ValidationException", "The provided KMS key for datastore cannot be located.")
_DATASTORE_ID = re.compile(r"[0-9a-z]{32}")


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _past_throttle(fn, attempts: int = 6):
    """``fn()``, retried with backoff only while HealthImaging answers ThrottlingException."""
    pause = 1.0
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or n == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _status(mi, datastore_id: str) -> str:
    try:
        return mi.get_datastore(datastoreId=datastore_id)["datastoreProperties"]["datastoreStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _wait_status(mi, datastore_id: str, done, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(mi, datastore_id)
        if done(status):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"data store still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_datastore(mi, datastore_id: str) -> None:
    """Delete the data store once it has left CREATING, then wait until it is gone."""
    _wait_status(mi, datastore_id, lambda s: s != "CREATING", 180)
    if _status(mi, datastore_id) not in ("DELETED", "GONE"):
        _past_throttle(lambda: mi.delete_datastore(datastoreId=datastore_id))
    _wait_status(mi, datastore_id, lambda s: s in ("DELETED", "GONE"), 180)


def _retire_key(kms, mi, key_id: str, users: list[str]) -> None:
    """Schedule the key's deletion, but only once no data store made with it still exists."""
    alive = [d for d in users if _status(mi, d) not in ("DELETED", "GONE")]
    if alive:
        raise AssertionError(f"{len(alive)} data store(s) still use the key; it is left enabled")
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _await_unusable(kms, key_arn: str, code: str, budget_s: float) -> None:
    """Poll Encrypt with the key until KMS itself refuses it with ``code``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kms.encrypt(KeyId=key_arn, Plaintext=b"probe")
        except ClientError as exc:
            got = exc.response["Error"]["Code"]
            if got == code:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"Encrypt with the key still succeeds after {budget_s:.0f}s")
        time.sleep(2)


def _names(mi, name: str) -> list[dict]:
    found = []
    for page in mi.get_paginator("list_datastores").paginate():
        found.extend(d for d in page["datastoreSummaries"] if d["datastoreName"] == name)
    return found


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CreateDatastore refuses a customer managed key that is scheduled for deletion, leaving no
    data store and no grant on the key, a key that does not exist draws a distinct refusal, and
    the same request with no key succeeds.

    Reference: https://docs.aws.amazon.com/healthimaging/latest/devguide/data-encryption.html
    """
    kms = ctx.client("kms")
    mi = ctx.client("medical-imaging")

    control = _past_throttle(lambda: mi.create_datastore(
        datastoreName=ctx.unique_name("sim2real-xsvc-mi-plain-"),
        clientToken=ctx.unique_name("sim2real-xsvc-tok-"),
        tags={"sim2real": _TAG},
    ))
    control_id = control["datastoreId"]
    ctx.on_cleanup(lambda d=control_id: _delete_datastore(mi, d))
    assert _DATASTORE_ID.fullmatch(control_id), f"datastoreId {control_id!r} is off its pattern"
    ended = _wait_status(mi, control_id, lambda s: s != "CREATING", _cap(ctx, 180))
    assert ended == "ACTIVE", f"the data store created with no key ended {ended!r}, not ACTIVE"

    users: list[str] = []
    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-mi-pending-"),
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, mi, k, users))
    key_shape = re.compile(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert key_shape.fullmatch(key_arn), f"CreateKey returned an ARN off its shape: {key_arn!r}"

    kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)
    deadline = time.monotonic() + _cap(ctx, 60)
    while (state := kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]) != "PendingDeletion":
        if time.monotonic() > deadline:
            raise AssertionError(f"ScheduleKeyDeletion left the key {state!r}")
        time.sleep(2)
    _await_unusable(kms, key_arn, "KMSInvalidStateException", _cap(ctx, 120))

    name = ctx.unique_name("sim2real-xsvc-mi-pending-")
    try:
        accepted = mi.create_datastore(
            datastoreName=name,
            clientToken=ctx.unique_name("sim2real-xsvc-tok-"),
            kmsKeyArn=key_arn,
            tags={"sim2real": _TAG},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
    else:
        users.append(accepted["datastoreId"])
        ctx.on_cleanup(lambda d=accepted["datastoreId"]: _delete_datastore(mi, d))
        kms.cancel_key_deletion(KeyId=key_arn)  # never leave an accepted store on an unusable key
        kms.enable_key(KeyId=key_arn)
        raise AssertionError(f"CreateDatastore accepted a key pending deletion: {accepted!r}")

    assert got == _REFUSAL, (
        f"CreateDatastore naming a key pending deletion must fail with {_REFUSAL!r}, got {got!r}"
    )

    leftover = _names(mi, name)
    assert leftover == [], f"the refused request left a data store behind: {leftover!r}"
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "PendingDeletion", f"the refused request changed the key's state to {state!r}"
    grants = [g for page in kms.get_paginator("list_grants").paginate(KeyId=key_arn)
              for g in page["Grants"]]
    assert grants == [], f"the refused request left {len(grants)} grant(s) on the key pending deletion"

    # Twin: a well-formed ARN of a key that does not exist draws the lookup refusal, not the
    # state refusal, so the answer above depends on the key's state rather than on any key.
    missing_arn = key_arn.rsplit("/", 1)[0] + "/" + str(uuid.uuid4())
    missing_name = ctx.unique_name("sim2real-xsvc-mi-missing-")
    try:
        stray = mi.create_datastore(
            datastoreName=missing_name,
            clientToken=ctx.unique_name("sim2real-xsvc-tok-"),
            kmsKeyArn=missing_arn,
            tags={"sim2real": _TAG},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        missing = (err.get("Code"), err.get("Message"))
    else:
        users.append(stray["datastoreId"])
        ctx.on_cleanup(lambda d=stray["datastoreId"]: _delete_datastore(mi, d))
        raise AssertionError(f"CreateDatastore accepted a key that does not exist: {stray!r}")
    assert missing == _MISSING, (
        f"CreateDatastore naming a key that does not exist must fail with {_MISSING!r}, "
        f"got {missing!r}"
    )
    assert _names(mi, missing_name) == [], "the refused request left a data store behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
