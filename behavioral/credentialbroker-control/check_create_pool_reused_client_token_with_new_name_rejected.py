"""create-pool-reused-client-token-with-new-name-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-pool-reused-client-token-with-new-name-rejected'
GROUP = 'idempotency'
SERVICES = ['credentialbroker-control']


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the not-found codes listed here are tolerated."""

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


def _refusal(fn):
    """(code, message, reason) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response.get("reason")
    raise AssertionError(
        f"the request was accepted and returned pool {answer.get('credentialProviderPoolId')!r}"
    )


def _wait_settled(cb, pool_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] in ("READY", "FAILED"):
            return pool
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {pool['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _purge(cb, pool_id: str, budget_s: float) -> None:
    _wait_settled(cb, pool_id, budget_s)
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
            raise AssertionError(f"pool {pool_id!r} still present {budget_s:.0f}s after delete")
        time.sleep(2)


def _ids_named(cb, name: str) -> list:
    hits, token = [], None
    while True:
        kw = {"nameContains": name}
        if token:
            kw["nextToken"] = token
        page = cb.list_credential_provider_pools(**kw)
        hits += [i["credentialProviderPoolId"] for i in page["items"] if i["name"] == name]
        token = page.get("nextToken")
        if not token:
            return hits


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A client token already spent on one pool is refused for a create naming another pool, which
    is not created; the same create under a fresh token succeeds.
    """
    cb = ctx.client("credentialbroker-control")
    token = str(uuid.uuid4())
    first_name = ctx.unique_name("sim2real-cbtok-a-")
    other_name = ctx.unique_name("sim2real-cbtok-b-")

    first = cb.create_credential_provider_pool(
        name=first_name, clientToken=token, tags={"sim2real": CHECK}
    )
    first_id = first["credentialProviderPoolId"]
    ctx.on_cleanup(_teardown(
        lambda p=first_id: _purge(cb, p, _budget(ctx, 240)), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"[a-z0-9]{1,64}", first_id), f"pool id has unexpected shape: {first_id!r}"
    settled = _wait_settled(cb, first_id, _budget(ctx, 240))
    assert settled["status"] == "READY", f"first pool settled as {settled['status']!r}"

    got = _refusal(lambda: cb.create_credential_provider_pool(
        name=other_name, clientToken=token, tags={"sim2real": CHECK}
    ))
    assert got == (
        "ValidationException",
        "clientToken was already used for a different CreateCredentialProviderPool request",
        "IDEMPOTENT_PARAMETER_MISMATCH",
    ), f"reusing the token for another name returned {got!r}"

    kept = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=first_id)
    assert kept["name"] == first_name and kept["status"] == "READY", (
        f"first pool reads name {kept['name']!r}, status {kept['status']!r} after the refusal"
    )

    second = cb.create_credential_provider_pool(
        name=other_name, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    second_id = second["credentialProviderPoolId"]
    ctx.on_cleanup(_teardown(
        lambda p=second_id: _purge(cb, p, _budget(ctx, 240)), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"[a-z0-9]{1,64}", second_id), f"pool id has unexpected shape: {second_id!r}"
    assert second_id != first_id, "a fresh token returned the pool the spent token created"
    done = _wait_settled(cb, second_id, _budget(ctx, 240))
    assert done["status"] == "READY" and done["name"] == other_name, (
        f"fresh-token pool settled as {done['status']!r} named {done['name']!r}"
    )

    # Once the listing shows the fresh-token pool, it has caught up past the refusal: that pool
    # must then be the only one under the name, so the refused create made none.
    deadline = time.monotonic() + _budget(ctx, 60)
    while True:
        ids = _ids_named(cb, other_name)
        if second_id in ids:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"fresh-token pool never listed; {len(ids)} entries under its name")
        time.sleep(2)
    assert ids == [second_id], f"{len(ids)} pools carry the name the refused create sent, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
