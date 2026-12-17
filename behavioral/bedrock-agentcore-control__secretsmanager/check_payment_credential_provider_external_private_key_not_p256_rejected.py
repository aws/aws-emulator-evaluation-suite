"""payment-credential-provider-external-private-key-not-p256-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "payment-credential-provider-external-private-key-not-p256-rejected"
GROUP = "cross-service"
SERVICES = ["bedrock-agentcore-control", "secretsmanager"]

_FIELD = "walletSigningKey"
_BAD_FORMAT = "Invalid authorizationPrivateKey format: Expected base64-encoded EC P-256 private key"


def _new_signing_key() -> str:
    priv = ec.generate_private_key(ec.SECP256R1())
    body = priv.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return base64.b64encode(body).decode("ascii")


def _code_and_message(call) -> tuple[str, str]:
    """The refusal ``call`` raises; returning normally is a failure that quotes the response."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {resp!r}")


def _cleanup_tolerating(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EXTERNAL authorizationPrivateKey is read from the caller's secret at create: while the
    secret's JSON key holds a valid P-256 key the create succeeds, once it holds anything else the
    create is refused and nothing is created, and restoring a valid key admits the identical call.
    """
    control = ctx.client("bedrock-agentcore-control")
    sm = ctx.client("secretsmanager")

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-xsvc-walletkey-"),
        SecretString=json.dumps({_FIELD: _new_signing_key()}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _cleanup_tolerating(
            lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )

    def request(provider: str) -> dict:
        return dict(
            name=provider,
            credentialProviderVendor="StripePrivy",
            providerConfigurationInput={
                "stripePrivyConfiguration": {
                    "appId": "privy-app-example",
                    "authorizationId": "privy-authorization-example",
                    "appSecret": "privyappsecretexample",
                    "authorizationPrivateKeySource": "EXTERNAL",
                    "authorizationPrivateKeyConfig": {"secretId": secret_arn, "jsonKey": _FIELD},
                }
            },
            tags={"sim2real": CHECK},
        )

    # Positive control: the same wiring with a valid key in the secret.
    control_name = ctx.unique_name("sim2real-xsvc-paykeyok-")
    ok = control.create_payment_credential_provider(**request(control_name))
    ctx.on_cleanup(
        _cleanup_tolerating(
            lambda: control.delete_payment_credential_provider(name=control_name), "ResourceNotFoundException"
        )
    )
    ok_conf = ok["providerConfigurationOutput"]["stripePrivyConfiguration"]
    assert ok_conf.get("authorizationPrivateKeySource") == "EXTERNAL", (
        f"control provider's key source was {ok_conf.get('authorizationPrivateKeySource')!r}"
    )

    # Break exactly one thing: the value under the JSON key is no longer a P-256 key.
    sm.put_secret_value(SecretId=secret_arn, SecretString=json.dumps({_FIELD: "not-a-signing-key"}))

    name = ctx.unique_name("sim2real-xsvc-paykeybad-")
    ctx.on_cleanup(
        _cleanup_tolerating(lambda: control.delete_payment_credential_provider(name=name), "ResourceNotFoundException")
    )
    got = _code_and_message(lambda: control.create_payment_credential_provider(**request(name)))
    assert got == ("ValidationException", _BAD_FORMAT), f"create with a non-P-256 key in the secret gave {got!r}"

    absent = _code_and_message(lambda: control.get_payment_credential_provider(name=name))
    assert absent == ("ResourceNotFoundException", "PaymentCredentialProvider not found"), (
        f"the refused create left something readable: {absent!r}"
    )

    # Restore a valid key; the identical call now succeeds.
    sm.put_secret_value(SecretId=secret_arn, SecretString=json.dumps({_FIELD: _new_signing_key()}))
    restored = None
    for attempt in range(8):
        try:
            restored = control.create_payment_credential_provider(**request(name))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))  # the secret's new current version settling
    conf = restored["providerConfigurationOutput"]["stripePrivyConfiguration"]
    ref = (conf["authorizationPrivateKeyArn"]["secretArn"] == secret_arn, conf.get("authorizationPrivateKeyJsonKey"))
    assert ref == (True, _FIELD), f"the restored provider's key reference was {ref!r}"

    read = control.get_payment_credential_provider(name=name)
    assert read["name"] == name, f"GetPaymentCredentialProvider returned {read.get('name')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
