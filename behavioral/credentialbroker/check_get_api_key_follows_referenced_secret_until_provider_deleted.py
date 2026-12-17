"""get-api-key-follows-referenced-secret-until-provider-deleted."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-api-key-follows-referenced-secret-until-provider-deleted"
GROUP = "api-key"
SERVICES = ["credentialbroker"]

_JSON_KEY = "partnerKey"
_ID = r"[a-z0-9]{1,64}"
_POOL_ARN = (
    rf"arn:aws[a-z-]*:credentialbroker:[a-z0-9-]{{1,64}}:[0-9]{{12}}:credentialproviderpool/{_ID}"
)
_NOT_FOUND = "Credential provider not found: "


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _assert_form(pattern: str, value: str, what: str) -> None:
    """Fail unless ``value`` fully matches the documented ``pattern``; only its length is shown."""
    assert re.fullmatch(pattern, value), (
        f"{what} of length {len(value)} does not match the documented form {pattern!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _await_status(ctx, read, want: str, what: str) -> dict:
    """Poll ``read()`` until its status is ``want``; a FAILED status or the deadline raises."""
    deadline = time.monotonic() + max(30.0, _left(ctx, 300.0) - 120.0)
    while True:
        body = read()
        status = body["status"]
        if status == want:
            return body
        if status == "FAILED":
            raise AssertionError(f"{what} reached FAILED instead of {want}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} at the deadline, expected {want!r}")
        time.sleep(2)


def _await_gone(read, budget_s: float, what: str) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundException, within ``budget_s``."""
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


def _await_key(ctx, broker, provider_arn: str, want: str) -> None:
    """Poll GetApiKey until it returns ``want``; key values are compared, never shown."""
    deadline = time.monotonic() + max(30.0, _left(ctx, 300.0) - 150.0)
    while True:
        got = broker.get_api_key(credentialProviderArn=provider_arn)["apiKey"]
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetApiKey still returns a key of length {len(got)} that is not the secret's "
                "current value"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An API key provider that references a secret returns the secret's current key, follows a
    new secret value, and once the provider is deleted the key can no longer be retrieved.
    """
    sm = ctx.client("secretsmanager")
    control = ctx.client("credentialbroker-control")
    broker = ctx.client("credentialbroker")

    first_key = f"k1-{uuid.uuid4().hex}"
    second_key = f"k2-{uuid.uuid4().hex}"
    secret_name = ctx.unique_name("sim2real-cb-apikey-")
    secret_arn = sm.create_secret(
        Name=secret_name,
        SecretString=json.dumps({_JSON_KEY: first_key}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )

    pool = control.create_credential_provider_pool(
        name=ctx.unique_name("sim2real-cb-pool-"), tags={"sim2real": CHECK}
    )
    pool_id = pool["credentialProviderPoolId"]
    ctx.on_cleanup(
        _teardown(
            lambda: (
                control.delete_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
                _await_gone(
                    lambda: control.get_credential_provider_pool(
                        credentialProviderPoolIdentifier=pool_id
                    ),
                    120.0,
                    "credential provider pool",
                ),
            ),
            "ResourceNotFoundException",
        )
    )
    _assert_form(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:[0-9]{{12}}:secret:"
        rf"{re.escape(secret_name)}-[A-Za-z0-9]{{6}}",
        secret_arn,
        "CreateSecret ARN",
    )
    _assert_form(_ID, pool_id, "credentialProviderPoolId")
    _assert_form(_POOL_ARN, pool["credentialProviderPoolArn"], "credentialProviderPoolArn")
    assert pool["credentialProviderPoolArn"].endswith(f"/{pool_id}"), (
        "credentialProviderPoolArn does not end with the pool's own id"
    )
    _await_status(
        ctx,
        lambda: control.get_credential_provider_pool(credentialProviderPoolIdentifier=pool_id),
        "READY",
        "credential provider pool",
    )

    provider = control.create_credential_provider(
        credentialProviderPoolIdentifier=pool_id,
        name=ctx.unique_name("sim2real-cb-apikey-"),
        providerConfigurationInput={
            "apiKeyConfiguration": {
                "apiKeySecretInput": {
                    "apiKeySecretReference": {"secretId": secret_arn, "jsonKey": _JSON_KEY}
                }
            }
        },
        tags={"sim2real": CHECK},
    )
    provider_id = provider["credentialProviderId"]
    provider_arn = provider["credentialProviderArn"]
    _assert_form(_ID, provider_id, "credentialProviderId")
    _assert_form(rf"{_POOL_ARN}/credentialprovider/{_ID}", provider_arn, "credentialProviderArn")
    own_path = f":credentialproviderpool/{pool_id}/credentialprovider/{provider_id}"
    assert provider_arn.endswith(own_path), (
        "credentialProviderArn does not name the provider's own pool id and provider id"
    )

    def _read_provider():
        return control.get_credential_provider(
            credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
        )

    ctx.on_cleanup(
        _teardown(
            lambda: (
                control.delete_credential_provider(
                    credentialProviderPoolIdentifier=pool_id,
                    credentialProviderIdentifier=provider_id,
                ),
                _await_gone(_read_provider, 120.0, "credential provider"),
            ),
            "ResourceNotFoundException",
        )
    )
    ready = _await_status(ctx, _read_provider, "READY", "credential provider")
    assert ready["providerType"] == "API_KEY", f"providerType is {ready['providerType']!r}"
    held = ready["providerConfiguration"]["apiKeyConfiguration"]["apiKeySecretOutput"]
    assert (held["apiKeySecretArn"], held["apiKeySecretSource"], held.get("apiKeySecretJsonKey")) == (
        secret_arn, "EXTERNAL", _JSON_KEY
    ), (
        f"the provider reports secret source {held['apiKeySecretSource']!r} and JSON key "
        f"{held.get('apiKeySecretJsonKey')!r}, not the referenced secret, 'EXTERNAL' and "
        f"{_JSON_KEY!r}"
    )

    got = broker.get_api_key(credentialProviderArn=provider_arn)["apiKey"]
    assert got == first_key, (
        f"GetApiKey returned a key of length {len(got)} that is not the referenced secret's key"
    )

    sm.put_secret_value(SecretId=secret_arn, SecretString=json.dumps({_JSON_KEY: second_key}))
    _await_key(ctx, broker, provider_arn, second_key)

    control.delete_credential_provider(
        credentialProviderPoolIdentifier=pool_id, credentialProviderIdentifier=provider_id
    )
    _await_gone(_read_provider, max(30.0, _left(ctx, 300.0) - 150.0), "credential provider")
    code, message = _refusal(lambda: broker.get_api_key(credentialProviderArn=provider_arn))
    message = message or ""
    assert code == "ResourceNotFoundException", (
        f"GetApiKey on the deleted provider gave code {code!r}, expected ResourceNotFoundException"
    )
    assert message.startswith(_NOT_FOUND) and message.endswith(
        f"/credentialprovider/{provider_id}"
    ), (
        f"GetApiKey on the deleted provider gave a message of length {len(message)} that does not "
        f"start with {_NOT_FOUND!r} and end with the deleted provider's own id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
