"""create-pool-with-taken-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pool-with-taken-name-rejected"
GROUP = "naming"
SERVICES = ["credentialbroker-control"]

_GONE = "ResourceNotFoundException"


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success raises naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _until_ready(cb, pool_id, ctx):
    """Status of the pool once it reads READY; FAILED raises at once."""
    deadline = time.monotonic() + max(30.0, _left(ctx, 300.0) - 60.0)
    while True:
        status = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)["status"]
        if status == "READY":
            return status
        if status == "FAILED":
            raise AssertionError("pool reached FAILED instead of READY")
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {status!r} when the wait ran out")
        time.sleep(2)


def _until_gone(cb, pool_id, ctx):
    """Return once the pool reads as not found; raise if it outlives the time left."""
    deadline = time.monotonic() + max(30.0, _left(ctx, 300.0) - 10.0)
    while True:
        try:
            cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("pool still readable after its delete was accepted")
        time.sleep(2)


def _drop(cb, pool_id, ctx):
    try:
        cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return
        raise
    _until_gone(cb, pool_id, ctx)


def _pools_named(cb, name):
    """Ids of the pools whose name is exactly ``name``, across all pages."""
    found, token = [], None
    while True:
        kwargs = {"nameContains": name}
        if token:
            kwargs["nextToken"] = token
        page = cb.list_credential_provider_pools(**kwargs)
        found.extend(i["credentialProviderPoolId"] for i in page["items"] if i["name"] == name)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second pool under a name an existing pool holds is refused with ConflictException and
    creates nothing; once the holder is deleted, the same request creates a new pool.
    """
    cb = ctx.client("credentialbroker-control")
    name = ctx.unique_name("sim2real-behav-cbname-")
    labels = {"sim2real": CHECK}

    holder = cb.create_credential_provider_pool(
        name=name, clientToken=ctx.unique_name("sim2real-ct-"), tags=labels
    )
    holder_id = holder["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=holder_id: _drop(cb, pid, ctx))
    status = _until_ready(cb, holder_id, ctx)
    assert status == "READY", f"holder pool settled as {status!r}, expected 'READY'"

    retry_token = ctx.unique_name("sim2real-ct-")
    got = _refusal(
        lambda: cb.create_credential_provider_pool(name=name, clientToken=retry_token, tags=labels)
    )
    assert got == ("ConflictException", f"CredentialProviderPool with name [{name}] already exists"), (
        f"taken-name create answered {got!r}"
    )
    held = _pools_named(cb, name)
    assert held == [holder_id], f"after the refusal {len(held)} pools hold the name, expected 1"

    cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=holder_id)
    _until_gone(cb, holder_id, ctx)

    reborn = cb.create_credential_provider_pool(name=name, clientToken=retry_token, tags=labels)
    reborn_id = reborn["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=reborn_id: _drop(cb, pid, ctx))
    assert reborn_id != holder_id, "the freed name was granted back the deleted pool's id"
    status = _until_ready(cb, reborn_id, ctx)
    assert status == "READY", f"pool created under the freed name settled as {status!r}"
    now_held = _pools_named(cb, name)
    assert now_held == [reborn_id], f"{len(now_held)} pools hold the freed name, expected the new one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
