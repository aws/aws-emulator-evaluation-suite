"""payment-credential-provider-external-app-secret-referenced-not-copied."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "payment-credential-provider-external-app-secret-referenced-not-copied"
GROUP = "cross-service"
SERVICES = ["bedrock-agentcore-control", "secretsmanager"]

_JSON_KEY = "privyAppSecret"
_OWNER = "bedrock-agentcore-identity"


def _p256_pkcs8_b64() -> str:
    """Base64 of a newly generated P-256 private key in PKCS8 DER."""
    key = ec.generate_private_key(ec.SECP256R1())
    raw = key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return base64.b64encode(raw).decode("ascii")


def _undo_unless_missing(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _versions(sm, arn: str) -> dict:
    """Version id -> sorted stages, for every version of the secret."""
    found: dict = {}
    kwargs = {"SecretId": arn, "IncludeDeprecated": True}
    while True:
        page = sm.list_secret_version_ids(**kwargs)
        found.update({v["VersionId"]: sorted(v.get("VersionStages", [])) for v in page["Versions"]})
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With appSecretSource EXTERNAL the StripePrivy provider points at the caller's own secret and
    JSON key without writing a version to it, keeps only its inline private key in a secret of its
    own, and deleting the provider retires that secret while the caller's secret stays readable.
    """
    control = ctx.client("bedrock-agentcore-control")
    sm = ctx.client("secretsmanager")

    app_value = ctx.unique_name("privyappvalue")
    own = sm.create_secret(
        Name=ctx.unique_name("sim2real-xsvc-privyapp-"),
        SecretString=json.dumps({_JSON_KEY: app_value}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    own_arn = own["ARN"]
    ctx.on_cleanup(
        _undo_unless_missing(
            lambda: sm.delete_secret(SecretId=own_arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    before = _versions(sm, own_arn)
    assert list(before.values()) == [["AWSCURRENT"]], f"a new secret should hold one version: {before!r}"

    name = ctx.unique_name("sim2real-xsvc-payext-")
    private_key = _p256_pkcs8_b64()
    created = control.create_payment_credential_provider(
        name=name,
        credentialProviderVendor="StripePrivy",
        providerConfigurationInput={
            "stripePrivyConfiguration": {
                "appId": "privy-app-example",
                "authorizationId": "privy-authorization-example",
                "appSecretSource": "EXTERNAL",
                "appSecretConfig": {"secretId": own_arn, "jsonKey": _JSON_KEY},
                "authorizationPrivateKey": private_key,
            }
        },
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _undo_unless_missing(
            lambda: control.delete_payment_credential_provider(name=name), "ResourceNotFoundException"
        )
    )

    got = control.get_payment_credential_provider(name=name)
    for source, resp in (("create", created), ("get", got)):
        conf = resp["providerConfigurationOutput"]["stripePrivyConfiguration"]
        summary = (conf["appSecretArn"]["secretArn"], conf.get("appSecretJsonKey"), conf.get("appSecretSource"))
        assert summary == (own_arn, _JSON_KEY, "EXTERNAL"), (
            f"{source}: the app secret reference was {summary[1:]!r} and "
            f"{'is' if summary[0] == own_arn else 'is not'} the caller's secret"
        )
        assert conf.get("authorizationPrivateKeySource") == "MANAGED", (
            f"{source}: authorizationPrivateKeySource was {conf.get('authorizationPrivateKeySource')!r}"
        )
    managed_arn = got["providerConfigurationOutput"]["stripePrivyConfiguration"]["authorizationPrivateKeyArn"][
        "secretArn"
    ]
    assert managed_arn.startswith(f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:"), (
        f"the private-key secret ARN is not a secret in this account and Region: {managed_arn!r}"
    )
    assert managed_arn != own_arn, "the inline private key was written into the caller's secret"

    # The provider's own secret holds exactly the inline private key and is owned by the service.
    held = json.loads(sm.get_secret_value(SecretId=managed_arn)["SecretString"])
    assert list(held.values()) == [private_key], (
        f"the private-key secret holds {len(held)} value(s) under keys {sorted(held)!r}, "
        "expected only the supplied private key"
    )
    owner = sm.describe_secret(SecretId=managed_arn).get("OwningService")
    assert owner == _OWNER, f"the private-key secret's OwningService was {owner!r}, expected {_OWNER!r}"

    # The caller's secret is only referenced: no new version, value untouched.
    after = _versions(sm, own_arn)
    assert after == before, f"the caller's secret versions changed from {before!r} to {after!r}"
    assert json.loads(sm.get_secret_value(SecretId=own_arn)["SecretString"]) == {_JSON_KEY: app_value}, (
        "the caller's secret value changed after the provider was created"
    )

    control.delete_payment_credential_provider(name=name)

    deadline = time.monotonic() + 60.0
    while True:
        if sm.describe_secret(SecretId=managed_arn).get("DeletedDate"):
            break
        if time.monotonic() > deadline:
            raise AssertionError("the provider's own private-key secret was not marked for deletion in 60s")
        time.sleep(2.0)

    kept = sm.describe_secret(SecretId=own_arn)
    assert not kept.get("DeletedDate"), "deleting the provider marked the caller's own secret for deletion"
    assert json.loads(sm.get_secret_value(SecretId=own_arn)["SecretString"]) == {_JSON_KEY: app_value}, (
        "the caller's secret is no longer readable with its value after the provider's delete"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
