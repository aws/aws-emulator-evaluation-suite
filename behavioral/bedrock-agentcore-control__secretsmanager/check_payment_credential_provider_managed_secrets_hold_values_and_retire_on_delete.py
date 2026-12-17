"""payment-credential-provider-managed-secrets-hold-values-and-retire-on-delete."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "payment-credential-provider-managed-secrets-hold-values-and-retire-on-delete"
GROUP = "cross-service"
SERVICES = ["bedrock-agentcore-control", "secretsmanager"]

_OWNER = "bedrock-agentcore-identity"
_MARKED = "You can't perform this operation on the secret because it was marked for deletion."


def _signing_key_b64() -> str:
    """A fresh EC P-256 private key, PKCS8 DER, base64: the form StripePrivy accepts."""
    der = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return base64.b64encode(der).decode("ascii")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _await_marked_deleted(sm, arn: str, budget_s: float = 60.0) -> dict:
    """DescribeSecret polled until it carries a DeletedDate."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = sm.describe_secret(SecretId=arn)
        if desc.get("DeletedDate"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"secret still not marked for deletion after {budget_s}s: {desc!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A MANAGED StripePrivy provider keeps its app secret and private key in two service-owned
    Secrets Manager secrets holding exactly the supplied values, and deleting the provider marks
    both secrets for deletion so they can no longer be read.
    """
    control = ctx.client("bedrock-agentcore-control")
    sm = ctx.client("secretsmanager")

    name = ctx.unique_name("sim2real-xsvc-paymgd-")
    app_secret = ctx.unique_name("privyapp")
    signing_key = _signing_key_b64()

    created = control.create_payment_credential_provider(
        name=name,
        credentialProviderVendor="StripePrivy",
        providerConfigurationInput={
            "stripePrivyConfiguration": {
                "appId": "privy-app-example",
                "authorizationId": "privy-authorization-example",
                "appSecret": app_secret,
                "authorizationPrivateKey": signing_key,
            }
        },
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _gone_ok(lambda: control.delete_payment_credential_provider(name=name), "ResourceNotFoundException")
    )

    conf = created["providerConfigurationOutput"]["stripePrivyConfiguration"]
    assert conf["appSecretSource"] == "MANAGED", f"appSecretSource was {conf.get('appSecretSource')!r}"
    assert conf["authorizationPrivateKeySource"] == "MANAGED", (
        f"authorizationPrivateKeySource was {conf.get('authorizationPrivateKeySource')!r}"
    )
    app_arn = conf["appSecretArn"]["secretArn"]
    key_arn = conf["authorizationPrivateKeyArn"]["secretArn"]
    prefix = f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:"
    for label, arn in (("app secret", app_arn), ("private key", key_arn)):
        assert arn.startswith(prefix), f"{label} ARN is not a secret in this account and Region: {arn!r}"
    assert app_arn != key_arn, "the app secret and the private key share one secret ARN"

    # The consumer read: each secret holds exactly the one value it was given, nothing else.
    for label, arn, value in (("app secret", app_arn, app_secret), ("private key", key_arn, signing_key)):
        stored = json.loads(sm.get_secret_value(SecretId=arn)["SecretString"])
        assert list(stored.values()) == [value], (
            f"the {label} secret holds {len(stored)} value(s) under keys {sorted(stored)!r}, "
            f"expected only the supplied value"
        )
        desc = sm.describe_secret(SecretId=arn)
        assert desc.get("OwningService") == _OWNER, (
            f"the {label} secret's OwningService was {desc.get('OwningService')!r}, expected {_OWNER!r}"
        )
        assert not desc.get("DeletedDate"), f"the {label} secret is already marked for deletion: {desc!r}"

    read_back = control.get_payment_credential_provider(name=name)
    rconf = read_back["providerConfigurationOutput"]["stripePrivyConfiguration"]
    assert (rconf["appSecretArn"]["secretArn"], rconf["authorizationPrivateKeyArn"]["secretArn"]) == (
        app_arn,
        key_arn,
    ), "GetPaymentCredentialProvider names different secrets than CreatePaymentCredentialProvider returned"

    control.delete_payment_credential_provider(name=name)
    code, msg = _refusal(lambda: control.get_payment_credential_provider(name=name))
    assert (code, msg) == ("ResourceNotFoundException", "PaymentCredentialProvider not found"), (
        f"reading the deleted provider gave {(code, msg)!r}"
    )

    for label, arn in (("app secret", app_arn), ("private key", key_arn)):
        _await_marked_deleted(sm, arn)
        code, msg = _refusal(lambda a=arn: sm.get_secret_value(SecretId=a))
        assert (code, msg) == ("InvalidRequestException", _MARKED), (
            f"reading the {label} secret after the provider's delete gave {(code, msg)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
