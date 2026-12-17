"""api-key-provider-external-secret-reference-reads-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-provider-external-secret-reference-reads-back"
GROUP = "representation"
SERVICES = ["bedrock-agentcore-control"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_secret(secrets, arn: str, budget_s: float = 30.0) -> None:
    """Force-delete the secret, then read until Secrets Manager no longer describes it."""
    secrets.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            secrets.describe_secret(SecretId=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"secret still described {budget_s:.0f}s after its forced delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A provider created over the caller's own secret reads back as EXTERNAL with that secret's ARN
    and JSON key, while a sibling created MANAGED reads back MANAGED with a secret of its own.
    """
    control = ctx.client("bedrock-agentcore-control")
    secrets = ctx.client("secretsmanager")

    json_key = "partnerApiKey"
    secret_arn = secrets.create_secret(
        Name=ctx.unique_name("apikey-ref-"),
        SecretString=json.dumps({json_key: "placeholder-key-value", "note": "unused field"}),
        Tags=[{"Key": "check", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_teardown(lambda: _remove_secret(secrets, secret_arn), "ResourceNotFoundException"))

    external_name = ctx.unique_name("apikey-ext-")
    created = control.create_api_key_credential_provider(
        name=external_name,
        apiKeySecretSource="EXTERNAL",
        apiKeySecretConfig={"secretId": secret_arn, "jsonKey": json_key},
        tags={"check": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: control.delete_api_key_credential_provider(name=external_name), "ResourceNotFoundException"
    ))

    managed_name = ctx.unique_name("apikey-mgd-")
    managed_created = control.create_api_key_credential_provider(
        name=managed_name,
        apiKeySecretSource="MANAGED",
        apiKey="placeholder-managed-key",
        tags={"check": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: control.delete_api_key_credential_provider(name=managed_name), "ResourceNotFoundException"
    ))

    got = control.get_api_key_credential_provider(name=external_name)
    read_back = {
        "name": got["name"],
        "apiKeySecretSource": got.get("apiKeySecretSource"),
        "apiKeySecretArn": got["apiKeySecretArn"]["secretArn"],
        "apiKeySecretJsonKey": got.get("apiKeySecretJsonKey"),
        "credentialProviderArn": got["credentialProviderArn"],
    }
    expected = {
        "name": external_name,
        "apiKeySecretSource": "EXTERNAL",
        "apiKeySecretArn": secret_arn,
        "apiKeySecretJsonKey": json_key,
        "credentialProviderArn": created["credentialProviderArn"],
    }
    assert read_back == expected, f"GetApiKeyCredentialProvider read back {read_back!r}, expected {expected!r}"

    managed = control.get_api_key_credential_provider(name=managed_name)
    assert managed.get("apiKeySecretSource") == "MANAGED", (
        f"the MANAGED provider reads back source {managed.get('apiKeySecretSource')!r}"
    )
    managed_secret = managed["apiKeySecretArn"]["secretArn"]
    assert re.fullmatch(rf"arn:aws:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:.+", managed_secret), (
        f"the MANAGED provider reads back a secretArn shaped {len(managed_secret)} chars, not a secret in this account"
    )
    assert managed_secret == managed_created["apiKeySecretArn"]["secretArn"], (
        "the MANAGED provider reads back a different secretArn from the one its create returned"
    )
    assert managed_secret != secret_arn, (
        "the MANAGED provider reads back the caller's external secret as its own"
    )
    assert managed["credentialProviderArn"] != got["credentialProviderArn"], (
        "the two providers read back the same credentialProviderArn"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
