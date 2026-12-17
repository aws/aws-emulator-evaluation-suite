"""deleted-provider-refuses-read-update-and-tag-with-404."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-provider-refuses-read-update-and-tag-with-404"
GROUP = "lifecycle"
SERVICES = ["credentialbroker-control"]

_ID = re.compile(r"^[a-z0-9]{1,64}$")
_PROVIDER_ARN = re.compile(
    r"^arn:aws[a-z-]*:credentialbroker:[a-z0-9-]+:[0-9]{12}:credentialproviderpool/"
    r"(?P<pool>[a-z0-9]{1,64})/credentialprovider/(?P<id>[a-z0-9]{1,64})$"
)
_FIELD = "token"


def _budget(ctx, default_s: float) -> float:
    """``default_s``, capped by the runner's remaining time."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(5.0, min(default_s, left - 10.0))


def _error(exc: ClientError) -> tuple[str, str, int]:
    return (
        exc.response["Error"]["Code"],
        exc.response["Error"].get("Message", ""),
        exc.response["ResponseMetadata"]["HTTPStatusCode"],
    )


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return _error(exc)
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ready(ctx, read, what: str) -> dict:
    """Poll ``read()`` until READY; FAILED raises."""
    budget_s = _budget(ctx, 180.0)
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["status"] == "READY":
            return got
        if got["status"] == "FAILED":
            raise AssertionError(f"{what} settled FAILED: statusReason={got.get('statusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _first_refusal(ctx, read, what: str) -> tuple[str, str, int]:
    """Poll ``read()`` until it is refused, and return that refusal."""
    budget_s = _budget(ctx, 120.0)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = read()
        except ClientError as exc:
            return _error(exc)
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _remove(ctx, delete, read, what: str) -> None:
    """Delete, then poll ``read()`` until not-found; any other refusal raises."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    budget_s = _budget(ctx, 50.0)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _drop_secret(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After an API key provider's delete finishes, reads by id and ARN, an update and a tag on it
    all fail ResourceNotFoundException (404). Its name, refused to a second create while it was
    live, is then accepted for a new provider in the same pool.
    """
    cb = ctx.client("credentialbroker-control")
    sm = ctx.client("secretsmanager")

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-cbref-"),
        SecretString=json.dumps({_FIELD: uuid.uuid4().hex}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(lambda a=secret_arn: _drop_secret(sm, a))
    assert re.match(r"^arn:aws[a-z-]*:secretsmanager:", secret_arn), f"secret ARN {secret_arn!r}"

    pool_id = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cbpool-"), clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["credentialProviderPoolId"]
    ctx.on_cleanup(lambda p=pool_id: _remove(
        ctx,
        lambda: cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=p),
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=p),
        "pool",
    ))
    assert _ID.match(pool_id), f"pool id has the wrong shape: {pool_id!r}"
    _ready(ctx, lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id), "pool")

    config = {"apiKeyConfiguration": {"apiKeySecretInput": {
        "apiKeySecretReference": {"secretId": secret_arn, "jsonKey": _FIELD},
    }}}
    name = ctx.unique_name("sim2real-cbprov-")

    def make_provider() -> tuple[str, str]:
        made = cb.create_credential_provider(
            credentialProviderPoolIdentifier=pool_id, name=name, clientToken=str(uuid.uuid4()),
            providerConfigurationInput=config, tags={"sim2real": CHECK},
        )
        pid = made["credentialProviderId"]
        ctx.on_cleanup(lambda p=pid: _remove(
            ctx,
            lambda: cb.delete_credential_provider(
                credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
            ),
            lambda: cb.get_credential_provider(
                credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
            ),
            "provider",
        ))
        parts = _PROVIDER_ARN.match(made["credentialProviderArn"])
        assert parts, f"provider ARN has the wrong shape: {made['credentialProviderArn']!r}"
        assert (parts["pool"], parts["id"]) == (pool_id, pid), "provider ARN names another pool or id"
        return pid, made["credentialProviderArn"]

    prov_id, prov_arn = make_provider()

    def read(identifier):
        return cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=identifier
        )

    _ready(ctx, lambda: read(prov_id), "provider")
    # Positive controls on the live provider: a read by ARN and a tag both succeed.
    assert read(prov_arn)["credentialProviderId"] == prov_id, "a read by ARN returned another provider"
    cb.tag_resource(resourceArn=prov_arn, tags={"phase": "live"})
    live = cb.list_tags_for_resource(resourceArn=prov_arn)["tags"]
    assert live.get("phase") == "live", f"the live provider's tags are {live!r}"

    # The live provider holds its name: a second create under it is refused.
    try:
        dup = cb.create_credential_provider(
            credentialProviderPoolIdentifier=pool_id, name=name, clientToken=str(uuid.uuid4()),
            providerConfigurationInput=config, tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        taken = _error(exc) + (exc.response.get("reason", ""),)
    else:
        extra = dup["credentialProviderId"]
        ctx.on_cleanup(lambda p=extra: _remove(
            ctx,
            lambda: cb.delete_credential_provider(
                credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
            ),
            lambda: read(p),
            "duplicate provider",
        ))
        raise AssertionError("a second provider was created under a live provider's name")
    assert taken == (
        "ConflictException", f"Credential provider [{name}] in pool [{pool_id}] already exists",
        409, "RESOURCE_ALREADY_EXISTS",
    ), f"a second create under the live provider's name: {taken!r}"
    holders = [p["credentialProviderId"] for p in
               cb.list_credential_providers(credentialProviderPoolIdentifier=pool_id)["items"]]
    assert holders == [prov_id], f"after the refused create the pool lists {holders!r}"

    deleted = cb.delete_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id
    )
    assert deleted["credentialProviderId"] == prov_id, "delete answered for another provider"
    assert deleted["providerType"] == "API_KEY", f"delete reported type {deleted['providerType']!r}"

    missing = (
        "ResourceNotFoundException",
        f"CredentialProvider [{prov_id}] not found in pool [{pool_id}]",
        404,
    )
    by_id = _first_refusal(ctx, lambda: read(prov_id), "provider")
    assert by_id == missing, f"read by id after delete: {by_id!r}"

    by_arn = _refusal(lambda: read(prov_arn))
    assert by_arn == missing, f"read by ARN after delete: {by_arn!r}"

    renamed = _refusal(lambda: cb.update_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id,
        name=ctx.unique_name("sim2real-cbprov-"),
    ))
    assert renamed == missing, f"update after delete: {renamed!r}"

    tagged = _refusal(lambda: cb.tag_resource(resourceArn=prov_arn, tags={"phase": "dead"}))
    assert tagged == ("ResourceNotFoundException", f"Resource not found: {prov_arn}", 404), f"tag after delete: {tagged!r}"

    listed = cb.list_credential_providers(credentialProviderPoolIdentifier=pool_id)["items"]
    assert listed == [], f"the deleted provider is still listed: {listed!r}"

    # The freed name is taken again by a new provider with a new id.
    reborn_id, _ = make_provider()
    assert reborn_id != prov_id, "the provider created under the freed name reused the deleted id"
    reborn = _ready(ctx, lambda: read(reborn_id), "new provider")
    assert reborn["name"] == name, f"the new provider has name {reborn['name']!r}, sent {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
