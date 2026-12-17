"""list-pools-summary-agrees-with-get-after-rename."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pools-summary-agrees-with-get-after-rename"
GROUP = "consistency"
SERVICES = ["credentialbroker-control"]

SHARED = ("createdAt", "credentialProviderPoolArn", "credentialProviderPoolId",
          "name", "status", "updatedAt")


def _wait_s(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(10.0, min(ceiling, left - 30.0))


def _settled(cb, pool_id: str, want_name: str, budget_s: float) -> dict:
    """GetCredentialProviderPool once the pool is READY under ``want_name``."""
    end = time.monotonic() + budget_s
    while True:
        cur = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if cur["status"] == "READY" and cur["name"] == want_name:
            return cur
        if cur["status"] == "FAILED" or time.monotonic() > end:
            raise AssertionError(
                f"pool did not settle READY as {want_name!r}: status {cur['status']!r}, "
                f"name {cur['name']!r}"
            )
        time.sleep(2)


def _summaries(cb, fragment: str) -> list[dict]:
    pager = cb.get_paginator("list_credential_provider_pools")
    return [it for page in pager.paginate(nameContains=fragment) for it in page["items"]]


def _summary_matching(cb, fragment: str, pool_id: str, detail: dict, budget_s: float) -> dict:
    """The listed summary of ``pool_id`` once it carries every field ``detail`` holds."""
    end = time.monotonic() + budget_s
    while True:
        mine = [s for s in _summaries(cb, fragment) if s["credentialProviderPoolId"] == pool_id]
        if len(mine) == 1 and all(mine[0].get(k) == detail.get(k) for k in SHARED):
            return mine[0]
        if time.monotonic() > end:
            seen = {k: mine[0].get(k) for k in SHARED} if mine else None
            want = {k: detail.get(k) for k in SHARED}
            raise AssertionError(f"listed {len(mine)} summary(ies); last {seen!r}, get had {want!r}")
        time.sleep(2)


def _remove(cb, pool_id: str) -> None:
    try:
        cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = time.monotonic() + 15
    while time.monotonic() < end:
        try:
            cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("pool still readable 15 s after its delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pool's ListCredentialProviderPools summary matches GetCredentialProviderPool on every shared
    field, before and after a rename, and the name filter follows the new name.
    """
    cb = ctx.client("credentialbroker-control")
    first = ctx.unique_name("sim2real-cbsum-")
    second = first + "-renamed"

    out = cb.create_credential_provider_pool(
        name=first, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    pool_id = out["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=pool_id: _remove(cb, pid))
    assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), f"pool id shape {pool_id!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
        rf":credentialproviderpool/{re.escape(pool_id)}",
        out["credentialProviderPoolArn"],
    ), f"pool ARN shape {out['credentialProviderPoolArn']!r}"

    before = _settled(cb, pool_id, first, _wait_s(ctx, 180.0))
    for key in SHARED:
        assert key in before, f"GetCredentialProviderPool omitted {key!r}: keys {sorted(before)!r}"
    listed = _summary_matching(cb, first, pool_id, before, _wait_s(ctx, 120.0))
    assert "encryptionConfiguration" not in listed, (
        f"the summary carried detail-only encryptionConfiguration: {sorted(listed)!r}"
    )

    renamed = cb.update_credential_provider_pool(
        credentialProviderPoolIdentifier=pool_id, name=second
    )
    assert renamed["credentialProviderPoolId"] == pool_id, "update answered for another pool"

    after = _settled(cb, pool_id, second, _wait_s(ctx, 180.0))
    assert after["createdAt"] == before["createdAt"], (
        f"rename moved createdAt from {before['createdAt']!r} to {after['createdAt']!r}"
    )
    assert after["credentialProviderPoolArn"] == before["credentialProviderPoolArn"], (
        "rename changed the pool ARN"
    )
    assert after["updatedAt"] >= before["updatedAt"], (
        f"updatedAt went backwards: {before['updatedAt']!r} then {after['updatedAt']!r}"
    )
    _summary_matching(cb, second, pool_id, after, _wait_s(ctx, 120.0))

    end = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        old_hits = [s for s in _summaries(cb, first) if s["name"] == first]
        if not old_hits:
            break
        if time.monotonic() > end:
            raise AssertionError(f"{len(old_hits)} pool(s) still listed under the old name")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
