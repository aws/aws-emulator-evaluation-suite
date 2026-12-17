"""deleted-api-key-provider-leaves-referenced-secret-intact."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-api-key-provider-leaves-referenced-secret-intact"
GROUP = "lifecycle"
SERVICES = ["credentialbroker-control"]

_ID = re.compile(r"^[a-z0-9]{1,64}$")
_SECRET_ARN = re.compile(r"^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@!-]+$")
_JSON_KEY = "api_key"


def _budget(ctx, default_s: float) -> float:
    """``default_s``, capped by the runner's remaining time."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(5.0, min(default_s, left - 10.0))


def _settle(ctx, read, what: str) -> dict:
    """Poll ``read()`` until its status is READY; FAILED raises."""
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


def _gone(ctx, read, what: str) -> ClientError:
    """Poll ``read()`` until it raises; returns the error it raised."""
    budget_s = _budget(ctx, 120.0)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = read()
        except ClientError as exc:
            return exc
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _delete_and_wait(ctx, delete, read, what: str) -> None:
    """Run ``delete()``, then wait until ``read()`` answers not-found; other errors raise."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    exc = _gone(ctx, read, what)
    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
        raise exc


def _delete_secret(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting an API key provider that references a caller-owned secret makes it read not-found
    and leave its pool's list, and leaves the secret in place: it reads back undeleted with its
    key, and a new provider on it settles READY.
    """
    cb = ctx.client("credentialbroker-control")
    sm = ctx.client("secretsmanager")
    key_value = uuid.uuid4().hex

    secret = sm.create_secret(
        Name=ctx.unique_name("sim2real-cbkey-"),
        SecretString=json.dumps({_JSON_KEY: key_value}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    secret_arn = secret["ARN"]
    ctx.on_cleanup(lambda a=secret_arn: _delete_secret(sm, a))
    assert _SECRET_ARN.match(secret_arn), f"secret ARN has the wrong shape: {secret_arn!r}"

    pool = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cbpool-"), clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    pool_id = pool["credentialProviderPoolId"]
    ctx.on_cleanup(lambda p=pool_id: _delete_and_wait(
        ctx,
        lambda: cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=p),
        lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=p),
        "pool",
    ))
    assert _ID.match(pool_id), f"pool id has the wrong shape: {pool_id!r}"
    _settle(ctx, lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id), "pool")

    def read_provider(pid):
        return cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=pid
        )

    reference = {"apiKeyConfiguration": {"apiKeySecretInput": {
        "apiKeySecretReference": {"secretId": secret_arn, "jsonKey": _JSON_KEY},
    }}}
    name = ctx.unique_name("sim2real-cbprov-")
    created = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=name,
        clientToken=str(uuid.uuid4()),
        providerConfigurationInput=reference,
        tags={"sim2real": CHECK},
    )
    prov_id = created["credentialProviderId"]
    ctx.on_cleanup(lambda p=prov_id: _delete_and_wait(
        ctx,
        lambda: cb.delete_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
        ),
        lambda: read_provider(p),
        "provider",
    ))
    assert _ID.match(prov_id), f"provider id has the wrong shape: {prov_id!r}"
    prov_arn = created["credentialProviderArn"]
    assert re.match(
        rf"^arn:aws[a-z-]*:credentialbroker:{ctx.region}:{ctx.account}:credentialproviderpool/"
        rf"{pool_id}/credentialprovider/{prov_id}$",
        prov_arn,
    ), f"provider ARN does not embed its pool and id: {prov_arn!r}"
    assert created["providerType"] == "API_KEY", f"providerType {created['providerType']!r}"

    ready = _settle(ctx, lambda: read_provider(prov_id), "provider")
    out = ready["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]
    assert out["apiKeySecretArn"] == secret_arn, "the provider reports a secret other than the referenced one"
    assert out["apiKeySecretSource"] == "EXTERNAL", f"apiKeySecretSource {out['apiKeySecretSource']!r}"
    assert out["apiKeySecretJsonKey"] == _JSON_KEY, f"apiKeySecretJsonKey {out['apiKeySecretJsonKey']!r}"
    assert key_value not in json.dumps(ready, default=str), "the provider read returned the key value"

    before = [p["credentialProviderId"] for p in
              cb.list_credential_providers(credentialProviderPoolIdentifier=pool_id)["items"]]
    assert before == [prov_id], f"the pool lists providers {before!r}, expected only the new one"

    deleted = cb.delete_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id
    )
    assert deleted["credentialProviderId"] == prov_id, "delete answered for another provider"

    err = _gone(ctx, lambda: read_provider(prov_id), "provider")
    got = (err.response["Error"]["Code"], err.response["Error"].get("Message", ""))
    assert got == (
        "ResourceNotFoundException", f"CredentialProvider [{prov_id}] not found in pool [{pool_id}]"
    ), f"read after delete: {got!r}"

    after = cb.list_credential_providers(credentialProviderPoolIdentifier=pool_id)["items"]
    assert after == [], f"the deleted provider is still listed: {after!r}"

    parent = cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    assert parent["status"] == "READY", f"the pool reads {parent['status']!r} after its provider left"

    # Read the referenced secret back through Secrets Manager: it is neither deleted nor
    # scheduled for deletion, and still holds the key under the same JSON field.
    described = sm.describe_secret(SecretId=secret_arn)
    assert described["ARN"] == secret_arn, "the secret reads back under another ARN"
    assert "DeletedDate" not in described, "the provider delete scheduled the referenced secret for deletion"
    stored = json.loads(sm.get_secret_value(SecretId=secret_arn)["SecretString"])
    assert sorted(stored) == [_JSON_KEY], f"the secret now holds fields {sorted(stored)!r}"
    assert stored[_JSON_KEY] == key_value, "the secret no longer holds the key it was created with"

    # Consequence: the same reference still serves a new provider that settles READY.
    second = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=ctx.unique_name("sim2real-cbprov-"),
        clientToken=str(uuid.uuid4()),
        providerConfigurationInput=reference,
        tags={"sim2real": CHECK},
    )
    second_id = second["credentialProviderId"]
    ctx.on_cleanup(lambda p=second_id: _delete_and_wait(
        ctx,
        lambda: cb.delete_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
        ),
        lambda: read_provider(p),
        "provider",
    ))
    assert _ID.match(second_id), f"provider id has the wrong shape: {second_id!r}"
    assert second_id != prov_id, "the second provider reused the deleted provider's id"
    again = _settle(ctx, lambda: read_provider(second_id), "second provider")
    again_out = again["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]
    assert again_out["apiKeySecretArn"] == secret_arn, "the second provider reports another secret"
    assert again_out["apiKeySecretSource"] == "EXTERNAL", (
        f"apiKeySecretSource {again_out['apiKeySecretSource']!r} on the second provider"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
