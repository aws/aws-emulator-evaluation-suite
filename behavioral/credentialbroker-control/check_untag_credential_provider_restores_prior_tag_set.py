"""untag-credential-provider-restores-prior-tag-set."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-credential-provider-restores-prior-tag-set"
GROUP = "tagging"
SERVICES = ["credentialbroker-control"]


def _limit(ctx, top: float) -> float:
    left = ctx.time_left()
    return top if left is None else max(10.0, min(top, left - 30.0))


def _missing(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _erase(delete, read, label: str) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 15
    while not _missing(read):
        if time.monotonic() > stop:
            raise AssertionError(f"{label} outlived its delete by 15 s")
        time.sleep(2)


def _ready_status(read, budget_s: float, label: str) -> None:
    stop = time.monotonic() + budget_s
    while True:
        status = read()["status"]
        if status == "READY":
            return
        if status == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"{label} reached {status!r} rather than READY")
        time.sleep(2)


def _tags_become(cb, arn: str, want: dict, budget_s: float, step: str) -> dict:
    """ListTagsForResource on ``arn`` once it equals ``want``."""
    stop = time.monotonic() + budget_s
    while True:
        have = cb.list_tags_for_resource(resourceArn=arn)["tags"]
        if have == want:
            return have
        if time.monotonic() > stop:
            raise AssertionError(f"{step}: tags are {have!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Untagging exactly the keys just added to a credential provider, one of them overwritten,
    restores the tag set it listed before, and leaves its pool's tags alone.
    """
    cb = ctx.client("credentialbroker-control")
    pool = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cbtag-"), clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK, "tier": "pool"},
    )
    pool_id = pool["credentialProviderPoolId"]
    pool_arn = pool["credentialProviderPoolArn"]
    ctx.on_cleanup(lambda pid=pool_id: _erase(
        lambda: cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pid),
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pid),
        "pool"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
        rf":credentialproviderpool/[a-z0-9]{{1,64}}",
        pool_arn,
    ), f"pool ARN shape {pool_arn!r}"
    _ready_status(lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
                  _limit(ctx, 180.0), "pool")

    original = {"sim2real": CHECK, "owner": "Example Corp"}
    prov = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=ctx.unique_name("sim2real-cbtag-p-"),
        clientToken=str(uuid.uuid4()),
        providerConfigurationInput={
            "apiKeyConfiguration": {"apiKeySecretInput": {"apiKey": "tagging-sample-key"}}
        },
        tags=original,
    )
    prov_id = prov["credentialProviderId"]
    prov_arn = prov["credentialProviderArn"]
    ctx.on_cleanup(lambda pv=prov_id, pid=pool_id: _erase(
        lambda: cb.delete_credential_provider(
            credentialProviderPoolIdentifier=pid, credentialProviderIdentifier=pv),
        lambda: cb.get_credential_provider(
            credentialProviderPoolIdentifier=pid, credentialProviderIdentifier=pv),
        "provider"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
        rf":credentialproviderpool/{re.escape(pool_id)}/credentialprovider/[a-z0-9]{{1,64}}",
        prov_arn,
    ), f"provider ARN shape {prov_arn!r}"
    _ready_status(lambda: cb.get_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id),
        _limit(ctx, 180.0), "provider")

    before = _tags_become(cb, prov_arn, original, _limit(ctx, 60.0), "after create")

    added = {"stage": "test", "empty": ""}
    cb.tag_resource(resourceArn=prov_arn, tags=added)
    _tags_become(cb, prov_arn, {**before, **added}, _limit(ctx, 60.0), "after the first tag")
    cb.tag_resource(resourceArn=prov_arn, tags={"stage": "prod"})
    _tags_become(cb, prov_arn, {**before, **added, "stage": "prod"}, _limit(ctx, 60.0),
                 "after overwriting one added key")

    cb.untag_resource(resourceArn=prov_arn, tagKeys=sorted(added))
    restored = _tags_become(cb, prov_arn, before, _limit(ctx, 60.0), "after untag")
    assert restored == original, f"restored tag set {restored!r} differs from {original!r}"

    pool_tags = cb.list_tags_for_resource(resourceArn=pool_arn)["tags"]
    assert pool_tags == {"sim2real": CHECK, "tier": "pool"}, (
        f"the pool's tags became {pool_tags!r} while its provider was tagged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
