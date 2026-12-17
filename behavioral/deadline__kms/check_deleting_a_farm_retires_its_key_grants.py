"""deleting-a-farm-retires-its-key-grants."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-a-farm-retires-its-key-grants"
GROUP = "encryption"
SERVICES = ["deadline", "kms"]

_FARM_ID = re.compile(r"farm-[0-9a-f]{32}")


def _wait_for(cond, label: str, limit_s: float):
    """Re-read ``cond`` with backoff until it holds; raise naming ``label`` when time runs out."""
    end = time.monotonic() + limit_s
    nap = 2.0
    while True:
        value = cond()
        if value:
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{label} did not happen within {limit_s:.0f}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


def _all_grants(kms, key: str) -> list:
    found, marker = [], None
    while True:
        kwargs = {"KeyId": key}
        if marker:
            kwargs["Marker"] = marker
        resp = kms.list_grants(**kwargs)
        found += resp["Grants"]
        if not resp.get("Truncated"):
            return found
        marker = resp["NextMarker"]


def _make_farm(deadline, display: str, key: str) -> str:
    """CreateFarm on ``key``; a quota refusal while another farm is still deleting is waited out."""
    nap = 2.0
    for n in range(8):
        try:
            resp = deadline.create_farm(
                displayName=display, kmsKeyArn=key, tags={"sim2real": CHECK})
            return resp["farmId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServiceQuotaExceededException" or n == 7:
                raise
            time.sleep(nap)
            nap = min(nap * 2, 30.0)
    raise AssertionError("unreachable")


def _farm_absent(deadline, farm_id: str) -> bool:
    try:
        deadline.get_farm(farmId=farm_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_farm(deadline, kms, farm_id: str, key: str) -> None:
    try:
        deadline.delete_farm(farmId=farm_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _farm_absent(deadline, farm_id), f"deletion of farm {farm_id}", 180.0)
    _wait_for(lambda: not _all_grants(kms, key), "retirement of the farm's grants", 900.0)


def _schedule(kms, key: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException" and (
            kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"] == "PendingDeletion"
        ):
            return
        raise


def _err(call) -> dict:
    """The error ``call`` was refused with; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Deleting a farm made with a customer managed key retires every grant it holds on the key,
    and the deleted farm is then neither readable nor updatable.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/key-management.html
    """
    kms = ctx.client("kms")
    deadline = ctx.client("deadline")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-retirekey-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _schedule(kms, key))
    key_shape = (rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                 r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
    assert re.fullmatch(key_shape, key), (
        f"CreateKey returned key ARN {key!r}, not a key ARN in this account and Region")

    farm_id = _make_farm(deadline, ctx.unique_name("sim2real-xsvc-retire-"), key)
    ctx.on_cleanup(lambda fid=farm_id: _remove_farm(deadline, kms, fid, key))
    assert _FARM_ID.fullmatch(farm_id), f"CreateFarm returned farmId {farm_id!r}"

    held = _wait_for(
        lambda: [g for g in _all_grants(kms, key)
                 if g.get("RetiringPrincipal") == "deadline.amazonaws.com"],
        "grants retirable by deadline.amazonaws.com on the farm key", 120.0)
    assert len(held) > 0, f"the farm holds no grant on its key: {held!r}"

    deadline.delete_farm(farmId=farm_id)
    _wait_for(lambda: _farm_absent(deadline, farm_id), "the farm to stop being found", 180.0)
    # The service retires the farm's grants after the farm is gone; wait for the key to be clear.
    _wait_for(lambda: not _all_grants(kms, key), "retirement of the deleted farm's grants", 900.0)

    read = _err(lambda: deadline.get_farm(farmId=farm_id))
    missing = f"Resource of type farm with id {farm_id} does not exist."
    assert (read["Code"], read["Message"]) == ("ResourceNotFoundException", missing), (
        f"GetFarm on the deleted farm answered {read!r}")
    write = _err(lambda: deadline.update_farm(farmId=farm_id, description="after delete"))
    assert (write["Code"], write["Message"]) == ("ResourceNotFoundException", missing), (
        f"UpdateFarm on the deleted farm answered {write!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
