"""create-farm-with-disabled-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-farm-with-disabled-key-rejected"
GROUP = "encryption"
SERVICES = ["deadline", "kms"]

_FARM_ID = re.compile(r"farm-[0-9a-f]{32}")


def _refused(call) -> dict:
    """Error of a call that must be refused; an accepted call fails the check with its response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"CreateFarm on a disabled key was accepted: {answer!r}")


def _grant_count(kms, key: str) -> int:
    pages = kms.get_paginator("list_grants").paginate(KeyId=key)
    return sum(len(page["Grants"]) for page in pages)


def _listed_under(deadline, display: str) -> list:
    pages = deadline.get_paginator("list_farms").paginate()
    return [f["farmId"] for page in pages for f in page["farms"] if f["displayName"] == display]


def _settle(read, label: str, limit_s: float = 900.0) -> None:
    end = time.monotonic() + limit_s
    nap = 1.0
    while True:
        if read():
            return
        if time.monotonic() > end:
            raise AssertionError(f"{label} not reached within {limit_s:.0f}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


def _farm_missing(deadline, farm_id: str) -> bool:
    try:
        deadline.get_farm(farmId=farm_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _teardown_farm(deadline, kms, farm_id: str, key: str) -> None:
    """Delete the farm and wait for it and every grant it holds on ``key`` to be gone."""
    try:
        deadline.delete_farm(farmId=farm_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _settle(lambda: _farm_missing(deadline, farm_id), f"farm {farm_id} deleted")
    _settle(lambda: _grant_count(kms, key) == 0, "farm grants retired")


def _teardown_key(kms, key: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFarm on a disabled customer managed key is refused with ResourceNotFoundException naming
    the key, creating no farm or grant; after EnableKey the identical call creates the farm.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/key-management.html
    """
    kms = ctx.client("kms")
    deadline = ctx.client("deadline")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-offkey-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _teardown_key(kms, key))
    key_shape = (rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                 r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
    assert re.fullmatch(key_shape, key), (
        f"CreateKey returned key ARN {key!r}, not a key ARN in this account and Region")
    kms.disable_key(KeyId=key)
    _settle(lambda: kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"] == "Disabled",
            "key Disabled", 60.0)

    display = ctx.unique_name("sim2real-xsvc-farm-")
    err = _refused(lambda: deadline.create_farm(
        displayName=display, kmsKeyArn=key, tags={"sim2real": CHECK}))
    assert (err["Code"], err["Message"]) == (
        "ResourceNotFoundException", f"The key {key} could not be found."), (
        f"CreateFarm on a disabled key answered {err!r}")
    assert _listed_under(deadline, display) == [], "a refused CreateFarm still listed a farm"
    assert _grant_count(kms, key) == 0, "a refused CreateFarm still left a grant on the key"

    kms.enable_key(KeyId=key)
    _settle(lambda: kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"] == "Enabled",
            "key Enabled", 60.0)

    farm_id = None
    nap = 2.0
    for attempt in range(8):
        try:
            farm_id = deadline.create_farm(
                displayName=display, kmsKeyArn=key, tags={"sim2real": CHECK})["farmId"]
            break
        except ClientError as exc:
            # A key just re-enabled can still read as unusable for a moment; quota waits on a
            # farm that is still deleting.
            code = exc.response["Error"]["Code"]
            if code not in ("ResourceNotFoundException", "ServiceQuotaExceededException") or (
                attempt == 7
            ):
                raise
            time.sleep(nap)
            nap = min(nap * 2, 20.0)
    ctx.on_cleanup(lambda fid=farm_id: _teardown_farm(deadline, kms, fid, key))
    assert _FARM_ID.fullmatch(farm_id), f"CreateFarm returned farmId {farm_id!r}"

    assert _listed_under(deadline, display) == [farm_id], (
        "after EnableKey, ListFarms does not list exactly the new farm under its name")
    named = deadline.get_farm(farmId=farm_id).get("kmsKeyArn")
    assert named == key, f"the farm created after EnableKey names kmsKeyArn {named!r}"
    _settle(lambda: _grant_count(kms, key) > 0, "a grant on the re-enabled key", 120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
