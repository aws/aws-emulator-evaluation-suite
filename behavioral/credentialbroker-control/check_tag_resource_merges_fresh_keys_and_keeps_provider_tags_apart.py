"""tag-resource-merges-fresh-keys-and-keeps-provider-tags-apart."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-merges-fresh-keys-and-keeps-provider-tags-apart"
GROUP = "tagging"
SERVICES = ["credentialbroker-control"]

_POOL_ARN = re.compile(r"^arn:aws[a-z-]*:credentialbroker:[a-z0-9-]+:[0-9]{12}:credentialproviderpool/[a-z0-9]{1,64}$")
_CHILD_ARN = re.compile(
    r"^arn:aws[a-z-]*:credentialbroker:[a-z0-9-]+:[0-9]{12}:credentialproviderpool/[a-z0-9]{1,64}"
    r"/credentialprovider/[a-z0-9]{1,64}$"
)


def _wait_s(ctx, default_s: float) -> float:
    """``default_s``, capped by the runner's remaining time."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(5.0, min(default_s, left - 10.0))


def _until_ready(ctx, read, what: str) -> None:
    """Poll ``read()`` until READY; FAILED raises."""
    budget_s = _wait_s(ctx, 180.0)
    deadline = time.monotonic() + budget_s
    while True:
        status = read()["status"]
        if status == "READY":
            return
        if status == "FAILED":
            raise AssertionError(f"{what} settled FAILED")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _purge(ctx, delete, read) -> None:
    """Delete, then poll ``read()`` until ResourceNotFoundException; other errors raise."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    budget_s = _wait_s(ctx, 50.0)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _forget_secret(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource adds fresh keys beside existing ones and overwrites a named key, UntagResource
    ignores an absent key, and a provider's tags stay separate from its pool's.
    """
    cb = ctx.client("credentialbroker-control")
    sm = ctx.client("secretsmanager")

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-cbtag-"),
        SecretString=json.dumps({"value": uuid.uuid4().hex}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(lambda a=secret_arn: _forget_secret(sm, a))
    assert re.match(r"^arn:aws[a-z-]*:secretsmanager:", secret_arn), f"secret ARN {secret_arn!r}"

    initial = {"sim2real": CHECK, "team": "alpha"}
    pool = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cbpool-"), clientToken=str(uuid.uuid4()), tags=initial
    )
    pool_id = pool["credentialProviderPoolId"]
    ctx.on_cleanup(lambda p=pool_id: _purge(
        ctx,
        lambda: cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=p),
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=p),
    ))
    pool_arn = pool["credentialProviderPoolArn"]
    assert _POOL_ARN.match(pool_arn), f"pool ARN has the wrong shape: {pool_arn!r}"
    _until_ready(ctx, lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id), "pool")

    def pool_tags() -> dict:
        return cb.list_tags_for_resource(resourceArn=pool_arn)["tags"]

    seen = pool_tags()
    assert seen == initial, f"the pool's create-time tags read back as {seen!r}"

    fresh = {"stage": "blue", "cost-center": "cc-0042"}
    cb.tag_resource(resourceArn=pool_arn, tags=fresh)
    merged = pool_tags()
    assert merged == {**initial, **fresh}, f"after adding fresh keys the pool's tags are {merged!r}"

    cb.tag_resource(resourceArn=pool_arn, tags={"team": "beta"})
    overwritten = pool_tags()
    assert overwritten == {**initial, **fresh, "team": "beta"}, (
        f"after overwriting one key the pool's tags are {overwritten!r}"
    )

    prov = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=ctx.unique_name("sim2real-cbprov-"),
        clientToken=str(uuid.uuid4()),
        providerConfigurationInput={"apiKeyConfiguration": {"apiKeySecretInput": {
            "apiKeySecretReference": {"secretId": secret_arn, "jsonKey": "value"},
        }}},
        tags={"sim2real": CHECK},
    )
    prov_id = prov["credentialProviderId"]
    ctx.on_cleanup(lambda p=prov_id: _purge(
        ctx,
        lambda: cb.delete_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
        ),
        lambda: cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
        ),
    ))
    prov_arn = prov["credentialProviderArn"]
    assert _CHILD_ARN.match(prov_arn), f"provider ARN has the wrong shape: {prov_arn!r}"
    assert prov_arn.startswith(pool_arn + "/"), "the provider ARN does not sit under its pool's ARN"
    _until_ready(ctx, lambda: cb.get_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id
    ), "provider")

    cb.tag_resource(resourceArn=prov_arn, tags={"layer": "child"})
    child = cb.list_tags_for_resource(resourceArn=prov_arn)["tags"]
    assert child == {"sim2real": CHECK, "layer": "child"}, f"the provider's tags are {child!r}"
    parent = pool_tags()
    assert parent == overwritten, f"tagging the provider changed its pool's tags to {parent!r}"

    cb.untag_resource(resourceArn=pool_arn, tagKeys=["stage", "never-set"])
    trimmed = pool_tags()
    expected = {k: v for k, v in overwritten.items() if k != "stage"}
    assert trimmed == expected, f"after untagging stage and an absent key the tags are {trimmed!r}"
    child_after = cb.list_tags_for_resource(resourceArn=prov_arn)["tags"]
    assert child_after == child, f"untagging the pool changed the provider's tags to {child_after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
