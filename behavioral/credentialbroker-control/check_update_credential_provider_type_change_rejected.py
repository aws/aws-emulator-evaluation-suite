"""update-credential-provider-type-change-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-credential-provider-type-change-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was accepted: {result!r}")


def _budget(ctx, floor: float = 20.0) -> float:
    """Seconds one wait may take: the runner's remaining time less a margin, at least ``floor``."""
    left = ctx.time_left()
    return max(floor, (left if left is not None else 300.0) - 20.0)


def _until_ready(read, label: str, budget_s: float) -> dict:
    """Poll ``read`` until READY; FAILED or an exhausted budget raises."""
    deadline = time.monotonic() + budget_s
    while True:
        state = read()
        if state["status"] == "READY":
            return state
        if state["status"] == "FAILED":
            raise AssertionError(f"{label} reached FAILED: {state.get('statusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} is {state['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _until_missing(read, label: str, budget_s: float) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still answers {state['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An update cannot change a provider's type: OAuth settings sent to an API key provider are
    refused and nothing in that request is applied, while the same request in the provider's own
    type is accepted.
    """
    sm = ctx.client("secretsmanager")
    cb = ctx.client("credentialbroker-control")

    key_secret = sm.create_secret(
        Name=ctx.unique_name("sim2real-behav-cbtype-"),
        SecretString=json.dumps({"key": secrets.token_hex(24)}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_teardown(
        lambda a=key_secret: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    pool_id = cb.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-behav-cbtype-pool-"), tags={"sim2real": CHECK}
    )["credentialProviderPoolId"]

    def read_pool() -> dict:
        return cb.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id)

    ctx.on_cleanup(_teardown(
        lambda p=pool_id: (
            cb.delete_credential_provider_pool(credentialProviderPoolIdentifier=p),
            _until_missing(read_pool, "pool", _budget(ctx, 10.0)),
        ),
        "ResourceNotFoundException",
    ))
    _until_ready(read_pool, "pool", _budget(ctx))

    original_name = ctx.unique_name("sim2real-behav-cbtype-prov-")
    prov_id = cb.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=original_name,
        providerConfigurationInput={"apiKeyConfiguration": {"apiKeySecretInput": {
            "apiKeySecretReference": {"secretId": key_secret, "jsonKey": "key"}}}},
        tags={"sim2real": CHECK},
    )["credentialProviderId"]

    def read_provider() -> dict:
        return cb.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id
        )

    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=prov_id: (
            cb.delete_credential_provider(
                credentialProviderPoolIdentifier=p, credentialProviderIdentifier=c),
            _until_missing(read_provider, "provider", _budget(ctx, 10.0)),
        ),
        "ResourceNotFoundException",
    ))
    before = _until_ready(read_provider, "provider", _budget(ctx))
    assert before["providerType"] == "API_KEY", f"created provider has type {before['providerType']!r}"

    wanted_name = ctx.unique_name("sim2real-behav-cbtype-next-")
    refused = _refusal(lambda: cb.update_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id,
        name=wanted_name, providerConfigurationInput={"oauthConfiguration": {}},
    ))
    assert refused == (
        "ValidationException",
        "configuration must specify apiKeyConfiguration for an API key credential provider.",
    ), (
        f"OAuth settings on an API key provider answered {refused!r}"
    )

    unchanged = _until_ready(read_provider, "provider after the refused update", _budget(ctx))
    assert unchanged["providerType"] == "API_KEY", (
        f"the refused update left the type {unchanged['providerType']!r}"
    )
    assert unchanged["name"] == original_name, (
        f"the refused update still renamed the provider to {unchanged['name']!r}"
    )
    assert unchanged["providerConfiguration"] == before["providerConfiguration"], (
        f"the refused update changed the configuration to {unchanged['providerConfiguration']!r}"
    )

    accepted = cb.update_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=prov_id,
        name=wanted_name, providerConfigurationInput={"apiKeyConfiguration": {}},
    )
    assert accepted["providerType"] == "API_KEY", f"the accepted update answered {accepted['providerType']!r}"
    after = _until_ready(read_provider, "provider after the accepted update", _budget(ctx))
    assert after["name"] == wanted_name, f"the accepted update left the name {after['name']!r}"
    assert after["providerConfiguration"] == before["providerConfiguration"], (
        f"an empty API key configuration changed the stored one to {after['providerConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
