"""create-farm-with-key-policy-denying-create-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-farm-with-key-policy-denying-create-grant-rejected"
GROUP = "encryption"
SERVICES = ["deadline", "kms"]

_FARM_ID = re.compile(r"farm-[0-9a-f]{32}")
_REFUSAL = "Request could not be completed: User does not have sufficient access to perform CreateGrant"


def _policy(account: str, region: str, deny_grants: bool) -> str:
    owner = {
        "Sid": "AccountOwnsKey",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }
    statements = [owner]
    if deny_grants:
        statements.append({
            "Sid": "NoGrantsThroughDeadline",
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "kms:CreateGrant",
            "Resource": "*",
            "Condition": {"StringEquals": {"kms:ViaService": f"deadline.{region}.amazonaws.com"}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _refusal(call) -> dict:
    """The Error ``call`` is refused with; if it succeeds, fail with what it returned."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"CreateFarm was accepted on a key that denies it grants: {resp!r}")


def _key_grants(kms, key: str) -> list:
    pages = kms.get_paginator("list_grants").paginate(KeyId=key)
    return [g for page in pages for g in page["Grants"]]


def _farms_named(deadline, name: str) -> list:
    pages = deadline.get_paginator("list_farms").paginate()
    return [f["farmId"] for page in pages for f in page["farms"] if f["displayName"] == name]


def _delete_farm_and_grants(deadline, kms, farm_id: str, key: str) -> None:
    """Delete the farm, then wait until GetFarm misses it and the key holds no grant."""
    try:
        deadline.delete_farm(farmId=farm_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + 900.0
    nap = 1.0
    while True:
        try:
            deadline.get_farm(farmId=farm_id)
            present = True
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            present = False
        if not present and not _key_grants(kms, key):
            return
        if time.monotonic() > end:
            raise AssertionError(f"farm {farm_id} or its key grants outlived 900s after delete")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


def _schedule_key_deletion(kms, key: str) -> None:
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFarm is refused with AccessDeniedException when the key policy denies kms:CreateGrant
    via Deadline Cloud, creating no farm and no grant; once the deny is lifted the same call works.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/key-management.html
    """
    kms = ctx.client("kms")
    deadline = ctx.client("deadline")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-nogrant-"),
        Policy=_policy(ctx.account, ctx.region, deny_grants=True),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key))
    key_shape = (rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                 r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
    assert re.fullmatch(key_shape, key), (
        f"CreateKey returned key ARN {key!r}, not a key ARN in this account and Region")
    assert kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"] == "Enabled", (
        "the new key is not Enabled")

    name = ctx.unique_name("sim2real-xsvc-farm-")
    err = _refusal(lambda: deadline.create_farm(
        displayName=name, kmsKeyArn=key, tags={"sim2real": CHECK}))
    assert (err["Code"], err["Message"]) == ("AccessDeniedException", _REFUSAL), (
        f"CreateFarm on a key denying CreateGrant via Deadline answered {err!r}")
    assert _farms_named(deadline, name) == [], "a refused CreateFarm still left a farm listed"
    assert _key_grants(kms, key) == [], "a refused CreateFarm still left a grant on the key"

    kms.put_key_policy(KeyId=key, PolicyName="default",
                       Policy=_policy(ctx.account, ctx.region, deny_grants=False))

    farm_id = None
    nap = 2.0
    for attempt in range(8):
        try:
            farm_id = deadline.create_farm(
                displayName=name, kmsKeyArn=key, tags={"sim2real": CHECK})["farmId"]
            break
        except ClientError as exc:
            # A replaced key policy takes a moment to apply; quota waits on a farm still deleting.
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "ServiceQuotaExceededException") or attempt == 7:
                raise
            time.sleep(nap)
            nap = min(nap * 2, 20.0)
    ctx.on_cleanup(lambda fid=farm_id: _delete_farm_and_grants(deadline, kms, fid, key))
    assert _FARM_ID.fullmatch(farm_id), f"CreateFarm returned farmId {farm_id!r}"

    assert _farms_named(deadline, name) == [farm_id], (
        "after the deny was lifted, ListFarms does not show exactly the new farm under its name")
    assert deadline.get_farm(farmId=farm_id).get("kmsKeyArn") == key, (
        "the farm created after the deny was lifted does not name its key")
    end = time.monotonic() + 120.0
    while True:
        if _key_grants(kms, key):
            break
        assert time.monotonic() < end, "no grant appeared on the key after CreateFarm succeeded"
        time.sleep(1.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
