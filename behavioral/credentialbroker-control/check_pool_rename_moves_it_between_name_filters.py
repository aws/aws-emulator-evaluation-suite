"""pool-rename-moves-it-between-name-filters."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pool-rename-moves-it-between-name-filters"
GROUP = "lifecycle"
SERVICES = ["credentialbroker-control"]

_GONE = "ResourceNotFoundException"


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _settle(cb, pool_id, ctx):
    """The pool once it reads READY, polled within the time left; FAILED raises at once."""
    deadline = time.monotonic() + max(30.0, _left(ctx, 300.0) - 60.0)
    while True:
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] == "READY":
            return pool
        if pool["status"] == "FAILED":
            raise AssertionError(f"pool reached FAILED: {pool.get('statusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {pool['status']!r} when the wait ran out")
        time.sleep(2)


def _ids_named(cb, fragment):
    """Ids of every pool whose name contains ``fragment``, across all pages."""
    ids, token = [], None
    while True:
        kwargs = {"nameContains": fragment}
        if token:
            kwargs["nextToken"] = token
        page = cb.list_credential_provider_pools(**kwargs)
        ids.extend(item["credentialProviderPoolId"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids


def _remove_pool(cb, pool_id, ctx):
    """Delete the pool and wait until it reads as not found; a failed delete raises."""
    try:
        cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return
        raise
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a pool keeps its id, ARN, creation time and tags, and moves it from the old
    name's filtered listing to the new one's; a create retried with its client token is one pool.
    """
    cb = ctx.client("credentialbroker-control")
    first = ctx.unique_name("sim2real-behav-cbfirst-")
    second = ctx.unique_name("sim2real-behav-cbsecond-")
    token = ctx.unique_name("sim2real-ct-")
    labels = {"sim2real": CHECK, "team": "ledger"}

    created = cb.create_credential_provider_pool(name=first, clientToken=token, tags=labels)
    pool_id = created["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=pool_id: _remove_pool(cb, pid, ctx))
    assert created["name"] == first, f"create echoed name {created['name']!r}, sent {first!r}"

    retried = cb.create_credential_provider_pool(name=first, clientToken=token, tags=labels)
    assert retried["credentialProviderPoolId"] == pool_id, (
        "a retry with the same client token minted a different pool id"
    )

    ready = _settle(cb, pool_id, ctx)
    assert ready["status"] == "READY", f"new pool settled as {ready['status']!r}, expected 'READY'"

    updated = cb.update_credential_provider_pool(
        credentialProviderPoolIdentifier=pool_id, name=second
    )
    assert updated["credentialProviderPoolId"] == pool_id, "update answered for a different pool id"

    renamed = _settle(cb, pool_id, ctx)
    assert renamed["status"] == "READY", f"renamed pool settled as {renamed['status']!r}"
    assert renamed["name"] == second, f"pool reads name {renamed['name']!r}, expected {second!r}"
    assert renamed["credentialProviderPoolArn"] == ready["credentialProviderPoolArn"], (
        "the pool ARN changed when the pool was renamed"
    )
    assert renamed["createdAt"] == ready["createdAt"], (
        f"createdAt moved from {ready['createdAt']!r} to {renamed['createdAt']!r} on rename"
    )

    under_new = _ids_named(cb, second)
    under_old = _ids_named(cb, first)
    assert under_new == [pool_id], f"listing filtered to the new name returned {len(under_new)} ids"
    assert under_old == [], f"listing filtered to the old name still returned {len(under_old)} ids"

    held = cb.list_tags_for_resource(resourceArn=renamed["credentialProviderPoolArn"])["tags"]
    assert held == labels, f"tags after rename are {held!r}, expected {labels!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
