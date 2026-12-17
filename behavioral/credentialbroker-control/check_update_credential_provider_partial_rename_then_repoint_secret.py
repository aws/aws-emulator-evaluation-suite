"""update-credential-provider-partial-rename-then-repoint-secret."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-credential-provider-partial-rename-then-repoint-secret"
GROUP = "provider-update"
SERVICES = ["credentialbroker-control"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, floor: float = 20.0) -> float:
    """How long one wait may run: what the runner leaves, less a margin, never below ``floor``."""
    left = ctx.time_left()
    return max(floor, (left if left is not None else 300.0) - 20.0)


def _settle(read, what: str, budget_s: float) -> dict:
    """Read until ``status`` leaves its transitional values; raise when it ends FAILED or never settles."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["status"] == "READY":
            return got
        if got["status"] == "FAILED":
            raise AssertionError(f"{what} ended FAILED: {got.get('statusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {got['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _gone(read, what: str, budget_s: float) -> ClientError:
    """Read until the resource answers ResourceNotFoundException, and return that error."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable as {got['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _secret(ctx, sm, json_key: str) -> str:
    """A Secrets Manager secret holding a made-up API key under ``json_key``; returns its ARN."""
    name = ctx.unique_name("sim2real-behav-cbkey-")
    value = json.dumps({json_key: secrets.token_hex(24)})
    arn = sm.create_secret(
        Name=name, SecretString=value, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ARN"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    return arn


def _api_key(output: dict) -> dict:
    return output["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A partial UpdateCredentialProvider changes only what it names: a rename keeps the secret
    reference, and a new secret reference keeps the new name, as reads and listings then show.
    """
    sm = ctx.client("secretsmanager")
    cb = ctx.client("credentialbroker-control")

    first_secret = _secret(ctx, sm, "apiKey")
    second_secret = _secret(ctx, sm, "token")

    pool = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-behav-cbpool-"), tags={"sim2real": CHECK}
    )
    pool_id = pool["credentialProviderPoolId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id: (
            cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=p),
            _gone(lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=p),
                  "pool", _wait_s(ctx, 10.0)),
        ),
        "ResourceNotFoundException",
    ))
    _settle(lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
            "pool", _wait_s(ctx))

    first_name = ctx.unique_name("sim2real-behav-cbprov-")
    created = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=first_name,
        providerConfigurationInput={"apiKeyConfiguration": {"apiKeySecretInput": {
            "apiKeySecretReference": {"secretId": first_secret, "jsonKey": "apiKey"}}}},
        tags={"sim2real": CHECK},
    )
    prov_id = created["credentialProviderId"]

    def get() -> dict:
        return cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id
        )

    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=prov_id: (
            cb.delete_credential_provider(
                credentialProviderPoolIdentifier=p, credentialProviderIdentifier=c),
            _gone(get, "provider", _wait_s(ctx, 10.0)),
        ),
        "ResourceNotFoundException",
    ))
    ready = _settle(get, "created provider", _wait_s(ctx))
    assert ready["providerType"] == "API_KEY", f"provider type is {ready['providerType']!r}"
    assert _api_key(ready) == {
        "apiKeySecretArn": first_secret, "apiKeySecretSource": "EXTERNAL", "apiKeySecretJsonKey": "apiKey",
    }, f"created provider reports secret output {_api_key(ready)!r}"

    second_name = ctx.unique_name("sim2real-behav-cbprov-renamed-")
    renamed = cb.update_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id,
        name=second_name,
    )
    assert renamed["status"] in ("UPDATING", "READY"), f"rename answered status {renamed['status']!r}"
    assert renamed["name"] == second_name, f"rename answered name {renamed['name']!r}"
    after_rename = _settle(get, "renamed provider", _wait_s(ctx))
    assert after_rename["name"] == second_name, f"after the rename the name is {after_rename['name']!r}"
    assert _api_key(after_rename) == _api_key(ready), (
        f"a name-only update changed the secret output to {_api_key(after_rename)!r}"
    )

    cb.update_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id,
        providerConfigurationInput={"apiKeyConfiguration": {"apiKeySecretInput": {
            "apiKeySecretReference": {"secretId": second_secret, "jsonKey": "token"}}}},
    )
    after_repoint = _settle(get, "repointed provider", _wait_s(ctx))
    assert after_repoint["name"] == second_name, (
        f"a configuration-only update changed the name to {after_repoint['name']!r}"
    )
    assert after_repoint["providerType"] == "API_KEY", (
        f"provider type after the update is {after_repoint['providerType']!r}"
    )
    assert _api_key(after_repoint) == {
        "apiKeySecretArn": second_secret, "apiKeySecretSource": "EXTERNAL", "apiKeySecretJsonKey": "token",
    }, f"repointed provider reports secret output {_api_key(after_repoint)!r}"

    listed = {}
    token = None
    while True:
        page = cb.list_credential_providers(
            credentialProviderPoolIdentifier=pool_id, **({"nextToken": token} if token else {})
        )
        listed.update({i["credentialProviderId"]: i for i in page["items"]})
        token = page.get("nextToken")
        if not token:
            break
    assert prov_id in listed, f"ListCredentialProviders omits the provider; it lists {len(listed)} item(s)"
    assert listed[prov_id]["name"] == second_name, (
        f"ListCredentialProviders names the provider {listed[prov_id]['name']!r}"
    )
    by_new_name = cb.list_credential_providers(
        credentialProviderPoolIdentifier=pool_id, nameContains=second_name
    )["items"]
    assert [i["credentialProviderId"] for i in by_new_name] == [prov_id], (
        f"filtering by the new name finds {[i['credentialProviderId'] for i in by_new_name]!r}"
    )
    by_old_name = cb.list_credential_providers(
        credentialProviderPoolIdentifier=pool_id, nameContains=first_name
    )["items"]
    assert by_old_name == [], f"filtering by the old name still finds {len(by_old_name)} provider(s)"

    cb.delete_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id
    )
    missing = _gone(get, "deleted provider", _wait_s(ctx))
    assert prov_id in missing.response["Error"]["Message"], (
        f"reading the deleted provider answered {missing.response['Error']['Message']!r}"
    )
    try:
        cb.update_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id,
            name=first_name,
        )
    except ClientError as exc:
        dead = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("updating the deleted provider succeeded")
    assert dead == ("ResourceNotFoundException", f"CredentialProvider [{prov_id}] not found in pool [{pool_id}]"), (
        f"updating the deleted provider answered {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
