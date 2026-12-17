"""deleted-pool-reads-not-found-and-frees-its-name."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-pool-reads-not-found-and-frees-its-name"
GROUP = "lifecycle"
SERVICES = ["credentialbroker-control"]

_POOL_ID = re.compile(r"^[a-z0-9]{1,64}$")
_POOL_ARN = re.compile(r"^arn:aws[a-z-]*:credentialbroker:[a-z0-9-]+:[0-9]{12}:credentialproviderpool/[a-z0-9]{1,64}$")


def _budget(ctx, default_s: float) -> float:
    """``default_s``, capped by the runner's remaining time."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(5.0, min(default_s, left - 10.0))


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_status(ctx, cb, pool_id: str, wanted: str) -> dict:
    """Poll GetCredentialProviderPool until ``wanted``; FAILED raises."""
    budget_s = _budget(ctx, 180.0)
    deadline = time.monotonic() + budget_s
    while True:
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] == wanted:
            return pool
        if pool["status"] == "FAILED":
            raise AssertionError(f"pool settled FAILED: statusReason={pool.get('statusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {pool['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _until_gone(ctx, cb, pool_id: str) -> tuple[str, str, int]:
    """Poll GetCredentialProviderPool until it refuses; returns that refusal."""
    budget_s = _budget(ctx, 120.0)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        except ClientError as exc:
            return (
                exc.response["Error"]["Code"],
                exc.response["Error"].get("Message", ""),
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
            )
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {pool['status']!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _delete_pool(ctx, cb, pool_id: str) -> None:
    """Delete the pool and wait until it reads not-found; other errors raise."""
    try:
        cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    budget_s = _budget(ctx, 50.0)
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


def _create(ctx, cb, name: str) -> tuple[str, str]:
    """Create a pool, register its delete and return (id, ARN)."""
    created = cb.create_credential_provider_pool(
        name=name, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
    )
    pool_id = created["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(ctx, cb, pid))
    assert _POOL_ID.match(pool_id), f"pool id has the wrong shape: {pool_id!r}"
    arn = created["credentialProviderPoolArn"]
    assert _POOL_ARN.match(arn), f"pool ARN has the wrong shape: {arn!r}"
    return pool_id, arn


def _duplicate_refusal(ctx, cb, name: str) -> tuple[str, str, int, str]:
    """(code, message, HTTP status, reason) of a create under ``name``; an accepted one is
    registered for deletion, then raises."""
    try:
        made = cb.create_credential_provider_pool(
            name=name, clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK}
        )
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response.get("reason", ""),
        )
    extra = made["credentialProviderPoolId"]
    ctx.on_cleanup(lambda pid=extra: _delete_pool(ctx, cb, pid))
    raise AssertionError("a second pool was created under a live pool's name")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A live pool holds its name: a second create under it is refused as a conflict. Once the
    pool finishes deleting, a read and a tag on it are refused as not-found, it leaves the
    name-filtered list, and the identical create then succeeds under a new id.
    """
    cb = ctx.client("credentialbroker-control")
    name = ctx.unique_name("sim2real-cbpool-")

    pool_id, arn = _create(ctx, cb, name)
    _until_status(ctx, cb, pool_id, "READY")
    # Positive control: the live pool accepts a tag.
    cb.tag_resource(resourceArn=arn, tags={"phase": "live"})
    live_tags = cb.list_tags_for_resource(resourceArn=arn)["tags"]
    assert live_tags.get("phase") == "live", f"the live pool's tags are {live_tags!r}"

    taken = _duplicate_refusal(ctx, cb, name)
    assert taken == (
        "ConflictException", f"CredentialProviderPool with name [{name}] already exists", 409,
        "RESOURCE_ALREADY_EXISTS",
    ), f"a second create under the live pool's name: {taken!r}"
    holders = [p["credentialProviderPoolId"] for p in cb.list_credential_provider_pools(nameContains=name)["items"]]
    assert holders == [pool_id], f"after the refused create the name is held by {holders!r}"

    deleted = cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    assert deleted["credentialProviderPoolId"] == pool_id, "delete answered for another pool"
    assert deleted["credentialProviderPoolArn"] == arn, "delete answered with another pool ARN"

    gone = _until_gone(ctx, cb, pool_id)
    missing = ("ResourceNotFoundException", f"CredentialProviderPool [{pool_id}] not found", 404)
    assert gone == missing, f"read after delete: {gone!r}"

    by_arn = _refusal(lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=arn))
    assert by_arn == missing, f"read by ARN: {by_arn!r}"

    tagged = _refusal(lambda: cb.tag_resource(resourceArn=arn, tags={"phase": "dead"}))
    assert tagged == ("ResourceNotFoundException", f"Resource not found: {arn}", 404), f"tag after delete: {tagged!r}"

    again = _refusal(lambda: cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id))
    assert again == missing, f"second delete: {again!r}"

    listed = cb.list_credential_provider_pools(nameContains=name)["items"]
    assert listed == [], f"the deleted pool is still listed: {listed!r}"

    reused_id, _ = _create(ctx, cb, name)
    assert reused_id != pool_id, "the pool created under the freed name reused the deleted id"
    reused = _until_status(ctx, cb, reused_id, "READY")
    assert reused["name"] == name, f"the new pool has name {reused['name']!r}, sent {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
