"""farm-with-customer-key-grants-deadline-farm-scoped-use."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "farm-with-customer-key-grants-deadline-farm-scoped-use"
GROUP = "encryption"
SERVICES = ["deadline", "kms"]

_FARM_ID = re.compile(r"farm-[0-9a-f]{32}")
_GRANT_OPS = {"CreateGrant", "Decrypt", "DescribeKey", "Encrypt", "GenerateDataKey"}


def _guarded(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _until(probe, what: str, budget_s: float):
    """Poll ``probe`` until it returns something truthy, or raise naming ``what``."""
    stop = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _grants(kms, key_id: str) -> list:
    out, marker = [], None
    while True:
        page = kms.list_grants(KeyId=key_id, **({"Marker": marker} if marker else {}))
        out.extend(page["Grants"])
        if not page.get("Truncated"):
            return out
        marker = page["NextMarker"]


def _new_farm(deadline, name: str, label: str, **extra) -> str:
    """CreateFarm, waiting out the per-Region farm quota a concurrent farm holds."""
    pause = 2.0
    for attempt in range(8):
        try:
            return deadline.create_farm(
                displayName=name, tags={"sim2real": label}, **extra)["farmId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServiceQuotaExceededException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _drop_farm(ctx, deadline, kms, farm_id: str, key_arn: str | None, reserve_s: float) -> None:
    """Delete the farm and wait until GetFarm no longer finds it, then until its key holds no
    grant, keeping ``reserve_s`` of the remaining time for the calls that follow."""
    _guarded(lambda: deadline.delete_farm(farmId=farm_id), "ResourceNotFoundException")()
    _until(lambda: _farm_gone(deadline, farm_id), f"farm {farm_id} to be deleted",
           min(180.0, _left(ctx, reserve_s)))
    if key_arn:
        _until(lambda: not _grants(kms, key_arn), "the deleted farm's grants to be retired",
               _left(ctx, reserve_s))


def _farm_gone(deadline, farm_id: str) -> bool:
    try:
        deadline.get_farm(farmId=farm_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _left(ctx, reserve_s: float) -> float:
    """Seconds this run or teardown may still wait, less ``reserve_s`` for the calls after it."""
    left = ctx.time_left()
    return 900.0 if left is None else max(left - reserve_s, 1.0)


def _drop_farm_then_key(ctx, deadline, kms, farm_id: str, key_arn: str) -> None:
    """Teardown: once the farm is gone the key is scheduled for deletion even if a grant outlives
    the bounded wait, since RetireGrant still works on a key pending deletion."""
    _guarded(lambda: deadline.delete_farm(farmId=farm_id), "ResourceNotFoundException")()
    _until(lambda: _farm_gone(deadline, farm_id), f"farm {farm_id} to be deleted",
           min(180.0, _left(ctx, 120.0)))
    try:
        _until(lambda: not _grants(kms, key_arn), "the deleted farm's grants to be retired",
               _left(ctx, 120.0))
    finally:
        _retire_key(kms, key_arn)


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A farm made with a customer managed key holds grants on it whose grantee and retiring
    principal are deadline.amazonaws.com, scoped by encryption context to the farm and account,
    and retired once the farm is deleted; a keyless farm names no key.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/key-management.html
    """
    kms = ctx.client("kms")
    deadline = ctx.client("deadline")

    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-farmkey-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_arn))
    key_shape = (rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                 r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
    assert re.fullmatch(key_shape, key_arn), (
        f"CreateKey returned key ARN {key_arn!r}, not a key ARN in this account and Region")

    plain_id = _new_farm(deadline, ctx.unique_name("sim2real-xsvc-plain-"), CHECK)
    ctx.on_cleanup(lambda fid=plain_id: _drop_farm(ctx, deadline, kms, fid, None, 120.0))
    assert _FARM_ID.fullmatch(plain_id), f"CreateFarm returned farmId {plain_id!r}"
    plain = deadline.get_farm(farmId=plain_id)
    assert "kmsKeyArn" not in plain, (
        f"a farm created without a key reads back kmsKeyArn {plain.get('kmsKeyArn')!r}")
    _drop_farm(ctx, deadline, kms, plain_id, None, 15.0)

    farm_id = _new_farm(
        deadline, ctx.unique_name("sim2real-xsvc-keyed-"), CHECK, kmsKeyArn=key_arn)
    ctx.on_cleanup(lambda fid=farm_id: _drop_farm_then_key(ctx, deadline, kms, fid, key_arn))
    assert _FARM_ID.fullmatch(farm_id), f"CreateFarm returned farmId {farm_id!r}"
    assert farm_id != plain_id, "two CreateFarm calls returned the same farmId"
    farm = deadline.get_farm(farmId=farm_id)
    assert farm.get("kmsKeyArn") == key_arn, (
        f"GetFarm kmsKeyArn is {farm.get('kmsKeyArn')!r}, not the key the farm was created with")

    scope = {"aws:deadline:farmId": farm_id, "aws:deadline:accountId": ctx.account}

    def documented_grant_present():
        grants = _grants(kms, key_arn)
        hit = [
            g for g in grants
            if set(g["Operations"]) == _GRANT_OPS
            and (g.get("Constraints") or {}).get("EncryptionContextSubset") == scope
        ]
        return (grants, hit) if hit else None

    grants, scoped = _until(
        documented_grant_present, "a farm-scoped grant with the documented operations", 120.0)
    principals = sorted({(g.get("GranteePrincipal"), g.get("RetiringPrincipal")) for g in grants})
    assert principals == [("deadline.amazonaws.com", "deadline.amazonaws.com")], (
        f"grantee/retiring principals on the farm key were {principals!r}")
    issuers = sorted({g.get("IssuingAccount") for g in scoped})
    assert f"arn:aws:iam::{ctx.account}:root" in issuers, (
        f"no farm-scoped grant was issued by the caller's account; issuers {issuers!r}")
    contexts = [g["Constraints"]["EncryptionContextSubset"] for g in grants if g.get("Constraints")]
    stray = [c for c in contexts if c != scope]
    assert not stray, (
        f"{len(stray)} of {len(contexts)} constrained grants carry an encryption context other than "
        f"this farm and account: keys {[sorted(c) for c in stray]!r}")
    lacking = [sorted(g["Operations"]) for g in grants if "Decrypt" not in g["Operations"]]
    assert not lacking, f"grants without Decrypt on the farm key: {lacking!r}"

    _drop_farm(ctx, deadline, kms, farm_id, key_arn, 15.0)
    left = _grants(kms, key_arn)
    assert left == [], f"{len(left)} grant(s) remain on the key after the farm was deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
