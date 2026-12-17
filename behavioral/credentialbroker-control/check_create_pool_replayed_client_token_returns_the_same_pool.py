"""create-pool-replayed-client-token-returns-the-same-pool."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-pool-replayed-client-token-returns-the-same-pool'
GROUP = 'idempotency'
SERVICES = ['credentialbroker-control']

# Members the replayed answer must repeat from the first one.
_STABLE = ("credentialProviderPoolArn", "credentialProviderPoolId", "name", "createdAt")


def _teardown(undo, *not_found: str):
    """Run ``undo``; the given not-found codes mean nothing is left to remove."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 30.0))


def _settled(cb, pool_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] in ("READY", "FAILED"):
            return pool
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {pool['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _retire(cb, pool_id: str, budget_s: float) -> None:
    _settled(cb, pool_id, budget_s)
    cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pool {pool_id!r} survives {budget_s:.0f}s after delete")
        time.sleep(2)


def _named(cb, name: str) -> tuple:
    """(ids named exactly ``name``, ids of every pool whose name contains it) from one walk."""
    exact, every, token = [], [], None
    while True:
        kw = {"nameContains": name}
        if token:
            kw["nextToken"] = token
        page = cb.list_credential_provider_pools(**kw)
        for item in page["items"]:
            every.append(item["credentialProviderPoolId"])
            if item["name"] == name:
                exact.append(item["credentialProviderPoolId"])
        token = page.get("nextToken")
        if not token:
            return exact, every


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateCredentialProviderPool with the same client token and parameters, before and
    after the pool is READY, answers with the first pool and creates no second one.
    """
    cb = ctx.client("credentialbroker-control")
    name = ctx.unique_name("sim2real-cbidem-")
    token = str(uuid.uuid4())
    request = {"name": name, "clientToken": token, "tags": {"sim2real": CHECK}}

    first = cb.create_credential_provider_pool(**request)
    pool_id = first["credentialProviderPoolId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id: _retire(cb, p, _budget(ctx, 240)), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), f"pool id has unexpected shape: {pool_id!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
        rf":credentialproviderpool/{pool_id}",
        first["credentialProviderPoolArn"],
    ), "CreateCredentialProviderPool returned an ARN of unexpected shape"

    early = cb.create_credential_provider_pool(**request)
    if early["credentialProviderPoolId"] != pool_id:
        ctx.on_cleanup(_teardown(
            lambda p=early["credentialProviderPoolId"]: _retire(cb, p, _budget(ctx, 240)),
            "ResourceNotFoundException",
        ))
    drift = {k: (first.get(k), early.get(k)) for k in _STABLE if first.get(k) != early.get(k)}
    assert not drift, f"replay before READY changed (first, replay): {drift!r}"

    pool = _settled(cb, pool_id, _budget(ctx, 240))
    assert pool["status"] == "READY", f"pool settled as {pool['status']!r}"

    late = cb.create_credential_provider_pool(**request)
    if late["credentialProviderPoolId"] != pool_id:
        ctx.on_cleanup(_teardown(
            lambda p=late["credentialProviderPoolId"]: _retire(cb, p, _budget(ctx, 240)),
            "ResourceNotFoundException",
        ))
    drift = {k: (first.get(k), late.get(k)) for k in _STABLE if first.get(k) != late.get(k)}
    assert not drift, f"replay after READY changed (first, replay): {drift!r}"

    # A pool created after the replays, under a name containing the replayed one: once one listing
    # shows it, that listing has caught up past the replays and must hold the replayed name once.
    control_name = f"{name}-ctl"
    control = cb.create_credential_provider_pool(
        name=control_name, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    control_id = control["credentialProviderPoolId"]
    ctx.on_cleanup(_teardown(
        lambda p=control_id: _retire(cb, p, _budget(ctx, 240)), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"[a-z0-9]{1,64}", control_id), (
        f"control pool id has unexpected shape: {control_id!r}"
    )
    assert control_id != pool_id, "a fresh token and name returned the replayed pool"

    deadline = time.monotonic() + _budget(ctx, 60)
    while True:
        listed = _named(cb, name)
        if control_id in listed[1]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"control pool never listed; {len(listed[0])} entries under the replayed name"
            )
        time.sleep(2)
    ids = listed[0]
    assert ids == [pool_id], f"{len(ids)} pools carry the name after three creates, expected 1"
    again = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    assert again["createdAt"] == first["createdAt"] and again["name"] == name, (
        f"Get reports createdAt {again['createdAt']!r} and name {again['name']!r} after the replays"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
