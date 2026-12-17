"""pool-create-settles-ready-and-resolves-by-id-and-arn."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pool-create-settles-ready-and-resolves-by-id-and-arn"
GROUP = "lifecycle"
SERVICES = ["credentialbroker-control"]

_POOL_ID = re.compile(r"^[a-z0-9]{1,64}$")
_POOL_ARN = re.compile(
    r"^arn:aws[a-z-]*:credentialbroker:(?P<region>[a-z0-9-]+):(?P<account>[0-9]{12})"
    r":credentialproviderpool/(?P<id>[a-z0-9]{1,64})$"
)


def _budget(ctx, default_s: float) -> float:
    """The wait a poll may spend: ``default_s``, capped by the runner's remaining time."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(5.0, min(default_s, left - 10.0))


def _pool_gone(cb, pool_id: str, budget_s: float) -> None:
    """Poll GetCredentialProviderPool until the pool reads not-found."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _delete_pool(ctx, cb, pool_id: str) -> None:
    """Delete the pool and wait until it reads not-found; a delete of a gone pool is fine."""
    try:
        cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _pool_gone(cb, pool_id, _budget(ctx, 50.0))


def _settled(ctx, cb, pool_id: str) -> dict:
    """Poll GetCredentialProviderPool until the pool reaches READY; FAILED raises."""
    budget_s = _budget(ctx, 180.0)
    deadline = time.monotonic() + budget_s
    while True:
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] == "READY":
            return pool
        if pool["status"] == "FAILED":
            raise AssertionError(f"pool settled FAILED: statusReason={pool.get('statusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {pool['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new pool settles to READY on its own, and a read by its id and by its ARN return the
    same pool with the name it was created under; a name filter lists exactly that pool.
    """
    cb = ctx.client("credentialbroker-control")
    name = ctx.unique_name("sim2real-cbpool-")

    created = cb.create_credential_provider_pool(
        name=name, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    pool_id = created["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(ctx, cb, pid))

    assert _POOL_ID.match(pool_id), f"pool id has the wrong shape: {pool_id!r}"
    arn = created["credentialProviderPoolArn"]
    parts = _POOL_ARN.match(arn)
    assert parts, f"pool ARN has the wrong shape: {arn!r}"
    assert parts["id"] == pool_id, "the pool ARN does not end in the pool id"
    assert parts["region"] == ctx.region, f"pool ARN names region {parts['region']!r}"
    assert parts["account"] == ctx.account, "pool ARN names another account"
    assert created["name"] == name, f"create echoed name {created['name']!r}, sent {name!r}"
    # The create starts the transition: only a model value that a poll then settles is accepted.
    assert created["status"] in ("CREATING", "READY"), f"create returned {created['status']!r}"

    ready = _settled(ctx, cb, pool_id)
    assert ready["credentialProviderPoolArn"] == arn, "a read by id returned another ARN"
    assert ready["name"] == name, f"a read by id returned name {ready['name']!r}"

    by_arn = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=arn)
    assert by_arn["credentialProviderPoolId"] == pool_id, "a read by ARN returned another pool id"
    assert by_arn["name"] == name, f"a read by ARN returned name {by_arn['name']!r}"
    assert by_arn["status"] == "READY", f"a read by ARN reported {by_arn['status']!r} after READY"

    listed = cb.list_credential_provider_pools(nameContains=name)
    entries = listed["items"]
    assert [e["credentialProviderPoolId"] for e in entries] == [pool_id], (
        f"a name filter matching one pool listed {len(entries)} entr(ies): {entries!r}"
    )
    assert entries[0]["name"] == name, f"the listed pool has name {entries[0]['name']!r}"
    assert entries[0]["status"] == "READY", f"the listed pool has status {entries[0]['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
