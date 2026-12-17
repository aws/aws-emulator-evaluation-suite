"""api-key-provider-limits-rejected-past-each-bound."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-provider-limits-rejected-past-each-bound"
GROUP = "credential-provider-limits"
SERVICES = ["credentialbroker-control"]

NAME_MAX = 128
API_KEY_MAX = 65536
TYPE_FILTER_MAX = 10
SECRET_ARN = re.compile(
    r"^arn:aws:secretsmanager:[a-z0-9-]+:(?P<account>[0-9]{12}):secret:[a-zA-Z0-9-_/+=.@!]+$"
)
PROVIDER_ARN = r"^arn:aws:credentialbroker:{region}:{account}:credentialproviderpool/{pool}/credentialprovider/[a-z0-9]{{1,64}}$"
NAME_TOO_LONG = (
    "2 validation errors detected: Value at 'name' failed to satisfy constraint: Member must have "
    "length less than or equal to 128; Value at 'name' failed to satisfy constraint: Member must "
    "satisfy regular expression pattern: [a-zA-Z0-9_.-]{1,128}"
)
KEY_TOO_LONG = (
    "1 validation error detected: Value at 'providerConfigurationInput.apiKeyConfiguration."
    "apiKeySecretInput.apiKey' failed to satisfy constraint: Member must have length less than or "
    "equal to 65536"
)
KEY_TOO_LARGE_TO_STORE = (
    "The credential value is too large to store in Secrets Manager. Provide a shorter value."
)
FILTER_TOO_LONG = (
    "1 validation error detected: Value at 'providerTypes' failed to satisfy constraint: Member "
    "must have length less than or equal to 10"
)


def _error(fn):
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _poll(read, done, what: str, attempts: int = 90, pause_s: float = 2.0):
    """``read()`` until ``done(result)`` holds; raises naming the wait when it never does."""
    for _ in range(attempts):
        answer = read()
        if done(answer):
            return answer
        time.sleep(pause_s)
    raise AssertionError(f"{what} never settled")


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_pool(cb, pool_id: str) -> None:
    cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)
    _poll(lambda: _gone(lambda: cb.get_credential_provider_pool(
        credentialProviderPoolIdentifier=pool_id)), bool, "the pool deletion")


def _delete_provider(cb, pool_id: str, provider_id: str) -> None:
    cb.delete_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
    )
    _poll(lambda: _gone(lambda: cb.get_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id)),
        bool, "the provider deletion")


def _api_key_config(key: str) -> dict:
    return {"apiKeyConfiguration": {"apiKeySecretInput": {"apiKey": key}}}


def _names(cb, pool_id: str, **filters) -> list[str]:
    """Every provider name a filtered listing of the pool returns, across pages."""
    names, token = [], None
    while True:
        page = cb.list_credential_providers(
            credentialProviderPoolIdentifier=pool_id, **filters, **({"nextToken": token} if token else {})
        )
        names.extend(item["name"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return names


def _create_refused(ctx, cb, pool_id: str, name: str, key: str):
    """(code, message) of a create expected to be refused; a provider it made anyway is deleted."""

    def attempt():
        made = cb.create_credential_provider(
            credentialProviderPoolIdentifier=pool_id, name=name,
            providerConfigurationInput=_api_key_config(key), tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(lambda pid=made["credentialProviderId"]: _delete_provider(
            cb, pool_id, pid), "ResourceNotFoundException"))
        return {k: made[k] for k in ("credentialProviderId", "name", "status")}

    return _error(attempt)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An API_KEY provider takes a 128-character name and a type filter of 10 entries, one past each is
    refused; a key at the 65536-character model maximum is refused as too large to store, the key one
    past it by length, neither creates a provider, and a stored key is never read back.
    """
    cb = ctx.client("credentialbroker-control")

    pool_name = ctx.unique_name("sim2real-behav-cbc-pool-")
    pool = cb.create_credential_provider_pool(name=pool_name, tags={"sim2real": CHECK})
    pool_id = pool["credentialProviderPoolId"]
    assert re.fullmatch(r"[a-z0-9]{1,64}", pool_id), "the pool id breaks ^[a-z0-9]{1,64}$"
    ctx.on_cleanup(_teardown(lambda: _delete_pool(cb, pool_id), "ResourceNotFoundException"))
    ready = _poll(lambda: cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
                  lambda p: p["status"] in ("READY", "FAILED"), "the new pool")
    assert ready["status"] == "READY", f"pool reached {ready['status']!r}, expected READY"

    base = ctx.unique_name("sim2real-behav-cbc-key_")
    name_at_max = (base + "_.-" * NAME_MAX)[:NAME_MAX]
    name_over = name_at_max + "a"
    key_at_max = secrets.token_hex(API_KEY_MAX // 2)
    stored_key = key_at_max[: API_KEY_MAX // 2]
    small_key = secrets.token_hex(16)
    assert len(name_at_max) == NAME_MAX and len(key_at_max) == API_KEY_MAX

    got = _create_refused(ctx, cb, pool_id, name_over, small_key)
    assert got == ("ValidationException", NAME_TOO_LONG), f"129-character name answered {got!r}"

    key_over_name = ctx.unique_name("sim2real-behav-cbc-over-")
    got = _create_refused(ctx, cb, pool_id, key_over_name, key_at_max + "0")
    assert got == ("ValidationException", KEY_TOO_LONG), f"65537-character key answered {got!r}"

    key_max_name = ctx.unique_name("sim2real-behav-cbc-max-")
    got = _create_refused(ctx, cb, pool_id, key_max_name, key_at_max)
    assert got == ("ValidationException", KEY_TOO_LARGE_TO_STORE), (
        f"65536-character key answered {got!r}"
    )

    made = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id, name=name_at_max,
        providerConfigurationInput=_api_key_config(stored_key), tags={"sim2real": CHECK},
    )
    provider_id = made["credentialProviderId"]
    ctx.on_cleanup(_teardown(lambda: _delete_provider(cb, pool_id, provider_id),
                             "ResourceNotFoundException"))
    arn_shape = PROVIDER_ARN.format(region=ctx.region, account=ctx.account, pool=pool_id)
    assert re.fullmatch(arn_shape, made["credentialProviderArn"]), (
        "the provider ARN is not a provider ARN under this pool, Region and account"
    )
    assert re.fullmatch(r"[a-z0-9]{1,64}", provider_id), "the provider id breaks ^[a-z0-9]{1,64}$"
    assert made["name"] == name_at_max and made["providerType"] == "API_KEY", (
        f"create answered name length {len(made['name'])}, type {made['providerType']!r}"
    )

    read = _poll(lambda: cb.get_credential_provider(credentialProviderPoolIdentifier=pool_id,
                                                    credentialProviderIdentifier=provider_id),
                 lambda p: p["status"] in ("READY", "FAILED"), "the new provider")
    assert read["status"] == "READY", f"provider reached {read['status']!r}, expected READY"
    assert read["name"] == name_at_max, f"stored name has length {len(read['name'])}, expected 128"
    stored = read["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]
    # A key supplied inline is held in a secret the service creates and owns, which reads back as MANAGED.
    assert stored["apiKeySecretSource"] == "MANAGED", f"secret source {stored['apiKeySecretSource']!r}"
    match = SECRET_ARN.fullmatch(stored["apiKeySecretArn"])
    assert match and match["account"] == ctx.account, "the key's secret ARN is not a secret in this account"
    assert stored_key not in json.dumps(read, default=str), "GetCredentialProvider returned the key"

    alternating = (["API_KEY", "OAUTH"] * TYPE_FILTER_MAX)[:TYPE_FILTER_MAX]
    listed = _names(cb, pool_id, providerTypes=alternating, nameContains=base)
    assert listed == [name_at_max], f"a 10-entry type filter listed {len(listed)} provider(s)"
    oauth_only = _names(cb, pool_id, providerTypes=["OAUTH"], nameContains=base)
    assert oauth_only == [], f"an OAUTH-only filter listed {len(oauth_only)} API_KEY provider(s)"

    got = _error(lambda: cb.list_credential_providers(
        credentialProviderPoolIdentifier=pool_id, providerTypes=alternating + ["API_KEY"]))
    assert got == ("ValidationException", FILTER_TOO_LONG), f"an 11-entry type filter answered {got!r}"

    assert _names(cb, pool_id, nameContains=key_over_name) == [], "the over-long key made a provider"
    assert _names(cb, pool_id, nameContains=key_max_name) == [], "the refused 65536 key made a provider"
    every = _names(cb, pool_id, nameContains=base)
    assert every == [name_at_max], f"the pool holds {len(every)} provider(s) named from the base"

    _delete_provider(cb, pool_id, provider_id)
    got = _error(lambda: cb.get_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id))
    assert got[0] == "ResourceNotFoundException", f"reading the deleted provider answered {got[0]!r}"
    assert provider_id in got[1] and pool_id in got[1], "the not-found message names neither the provider nor its pool"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
