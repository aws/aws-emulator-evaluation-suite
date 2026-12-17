"""api-key-provider-get-and-list-agree-with-create."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'api-key-provider-get-and-list-agree-with-create'
GROUP = 'provider-configuration'
SERVICES = ['credentialbroker-control']

# Members a ListCredentialProviders summary shares with GetCredentialProvider.
_SHARED = (
    "createdAt", "credentialProviderArn", "credentialProviderId", "credentialProviderPoolId",
    "name", "providerType", "status", "statusReason", "updatedAt",
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; a not-found code named here means it was already gone."""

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


def _settle(read, what: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        body = read()
        if body["status"] in ("READY", "FAILED"):
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {body['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_and_wait(read, delete, what: str, budget_s: float) -> None:
    _settle(read, what, budget_s)
    delete()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f}s after delete")
        time.sleep(2)


def _summary(cb, pool_id: str, provider_id: str):
    token = None
    while True:
        kw = {"credentialProviderPoolIdentifier": pool_id}
        if token:
            kw["nextToken"] = token
        page = cb.list_credential_providers(**kw)
        for item in page["items"]:
            if item["credentialProviderId"] == provider_id:
                return item
        token = page.get("nextToken")
        if not token:
            return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An API_KEY provider reads back through Get with the name and secret reference it was created
    with, and its ListCredentialProviders entry agrees with Get on every shared member.
    """
    cb = ctx.client("credentialbroker-control")
    sm = ctx.client("secretsmanager")

    secret = sm.create_secret(
        Name=ctx.unique_name("sim2real-cbprov-key-"),
        SecretString=json.dumps({"token": "sample-api-key-material"}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    secret_arn = secret["ARN"]
    ctx.on_cleanup(_teardown(
        lambda a=secret_arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:\S+", secret_arn
    ), f"CreateSecret returned an ARN of unexpected shape: {secret_arn!r}"

    pool = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cbprov-pool-"), tags={"sim2real": CHECK}
    )
    pool_id = pool["credentialProviderPoolId"]

    def read_pool(p=pool_id):
        return cb.get_credential_provider_pool(credentialProviderPoolIdentifier=p)

    ctx.on_cleanup(_teardown(
        lambda p=pool_id: _delete_and_wait(
            read_pool,
            lambda: cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=p),
            "pool", _budget(ctx, 240),
        ),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), f"pool id has unexpected shape: {pool_id!r}"
    ready_pool = _settle(read_pool, "pool", _budget(ctx, 240))
    assert ready_pool["status"] == "READY", f"pool settled as {ready_pool['status']!r}"

    name = ctx.unique_name("sim2real-cbprov-")
    created = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=name,
        providerConfigurationInput={"apiKeyConfiguration": {"apiKeySecretInput": {
            "apiKeySecretReference": {"secretId": secret_arn, "jsonKey": "token"},
        }}},
        tags={"sim2real": CHECK},
    )
    provider_id = created["credentialProviderId"]

    def read_provider(p=provider_id):
        return cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
        )

    ctx.on_cleanup(_teardown(
        lambda p=provider_id: _delete_and_wait(
            read_provider,
            lambda: cb.delete_credential_provider(
                credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=p
            ),
            "provider", _budget(ctx, 240),
        ),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[a-z0-9]{1,64}", provider_id), (
        f"provider id has unexpected shape: {provider_id!r}"
    )
    provider_arn = created["credentialProviderArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:credentialbroker:{re.escape(ctx.region)}:{ctx.account}"
        rf":credentialproviderpool/{pool_id}/credentialprovider/{provider_id}",
        provider_arn,
    ), f"CreateCredentialProvider returned an ARN of unexpected shape: {provider_arn!r}"

    got = _settle(read_provider, "provider", _budget(ctx, 240))
    assert got["status"] == "READY", (
        f"provider settled as {got['status']!r} (reason {got.get('statusReason')!r})"
    )
    assert got["name"] == name, f"GetCredentialProvider name {got['name']!r}, sent {name!r}"
    assert got["providerType"] == "API_KEY", f"providerType {got['providerType']!r}, expected API_KEY"
    assert got["credentialProviderArn"] == provider_arn, "Get returned a different ARN than the create"
    assert got["credentialProviderPoolId"] == pool_id, (
        "Get names a different parent pool than the one the provider was created in"
    )
    secret_out = got["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]
    assert secret_out == {
        "apiKeySecretArn": secret_arn, "apiKeySecretSource": "EXTERNAL", "apiKeySecretJsonKey": "token",
    }, f"apiKeySecretOutput {secret_out!r} does not describe the referenced secret"

    # The listing may trail the Get; poll until both reads agree, and report the last difference.
    deadline = time.monotonic() + _budget(ctx, 60)
    while True:
        summary = _summary(cb, pool_id, provider_id)
        fresh = read_provider()
        diff = None
        if summary is None:
            diff = "provider absent from ListCredentialProviders"
        else:
            diff = {
                k: (summary.get(k), fresh.get(k)) for k in _SHARED if summary.get(k) != fresh.get(k)
            } or None
        if diff is None:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"list entry and Get disagree as (list, get): {diff!r}")
        time.sleep(2)
    assert summary["name"] == name and summary["status"] == "READY", (
        f"agreed entry has name {summary['name']!r} and status {summary['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
