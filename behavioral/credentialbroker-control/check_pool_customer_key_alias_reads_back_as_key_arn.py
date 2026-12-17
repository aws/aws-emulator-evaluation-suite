"""pool-customer-key-alias-reads-back-as-key-arn."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'pool-customer-key-alias-reads-back-as-key-arn'
GROUP = 'pool-configuration'
SERVICES = ['credentialbroker-control']

_SETTLED = ("READY", "FAILED")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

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


def _pool_until_settled(cb, pool_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        pool = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
        if pool["status"] in _SETTLED:
            return pool
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still {pool['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_pool(cb, pool_id: str, budget_s: float) -> None:
    """Delete once the pool has settled, then wait until reads report it gone."""
    _pool_until_settled(cb, pool_id, budget_s)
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
            raise AssertionError(f"pool {pool_id!r} still readable {budget_s:.0f}s after delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pool created with a customer managed key named by alias stores and returns the resolved key
    ARN, keeps the name it was given, and lists the tags set at create.
    """
    cb = ctx.client("credentialbroker-control")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="credential pool encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", key_arn
    ), f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"

    alias = "alias/" + ctx.unique_name("sim2real-cbpool-key-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(_teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))

    name = ctx.unique_name("sim2real-cbpool-")
    created = cb.create_credential_provider_pool(
        name=name,
        encryptionConfiguration={"customerManaged": {"kmsKeyIdentifier": alias}},
        tags={"sim2real": CHECK, "purpose": "alias-resolution"},
    )
    pool_id = created["credentialProviderPoolId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id: _remove_pool(cb, p, _budget(ctx, 240)), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), f"pool id has unexpected shape: {pool_id!r}"
    pool_arn = created["credentialProviderPoolArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
        rf":credentialproviderpool/{pool_id}",
        pool_arn,
    ), f"CreateCredentialProviderPool returned an ARN of unexpected shape: {pool_arn!r}"
    assert created["status"] in ("CREATING", "READY"), (
        f"create returned status {created['status']!r}"
    )

    pool = _pool_until_settled(cb, pool_id, _budget(ctx, 240))
    assert pool["status"] == "READY", (
        f"pool settled as {pool['status']!r} (reason {pool.get('statusReason')!r}), expected READY"
    )
    assert pool["name"] == name, f"GetCredentialProviderPool name {pool['name']!r}, sent {name!r}"
    assert pool["credentialProviderPoolArn"] == pool_arn, (
        "GetCredentialProviderPool returned a different ARN than the create"
    )
    stored = pool.get("encryptionConfiguration")
    assert stored == {"customerManaged": {"kmsKeyIdentifier": key_arn}}, (
        f"pool encryption configuration {stored!r}; expected the alias resolved to the key ARN"
    )

    listed = cb.list_tags_for_resource(resourceArn=pool_arn)["tags"]
    assert listed == {"sim2real": CHECK, "purpose": "alias-resolution"}, (
        f"ListTagsForResource returned {listed!r}, not the tags set at create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
