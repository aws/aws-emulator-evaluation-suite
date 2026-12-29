"""decrypt-data-rsa-oaep-under-other-hash-rejected."""
from __future__ import annotations

import base64
import os
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from behavioral_harness import tags

CHECK = 'decrypt-data-rsa-oaep-under-other-hash-rejected'
GROUP = 'asymmetric-decryption'
SERVICES = ['payment-cryptography-data']

EXPECTED_MESSAGE = (
    "Asymmetric decrypt operation failed. Please try again with the correct ciphertext and "
    "decryption parameters."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _wait_ready(pc, arn: str, ctx) -> None:
    """Poll GetKey until the new key pair reports CREATE_COMPLETE, within the check's budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(120.0, 120.0 if left is None else left - 30.0)
    while True:
        state = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
        if state == "CREATE_COMPLETE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"key pair still {state!r} when the wait for CREATE_COMPLETE ran out")
        time.sleep(1.0)


@tags("axis:rejection", "cap:unclassified", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RSA ciphertext sealed with OAEP over SHA-256 is refused by DecryptData naming OAEP over
    SHA-1, and the same ciphertext then opens when the request names SHA-256.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/DataAPIReference/API_DecryptData.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    tag = ctx.unique_name("sim2real-behav-pcd-oaep-")

    created = pc.create_key(
        KeyAttributes={
            "KeyUsage": "TR31_D1_ASYMMETRIC_KEY_FOR_DATA_ENCRYPTION",
            "KeyClass": "ASYMMETRIC_KEY_PAIR",
            "KeyAlgorithm": "RSA_2048",
            "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
        },
        Exportable=True,
        Enabled=True,
        Tags=[{"Key": "sim2real", "Value": tag}],
    )
    arn = created["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3), "ResourceNotFoundException"
    ))
    _wait_ready(pc, arn, ctx)

    pem = base64.b64decode(pc.get_public_key_certificate(KeyIdentifier=arn)["KeyCertificate"])
    public = x509.load_pem_x509_certificate(pem).public_key()
    assert isinstance(public, rsa.RSAPublicKey), f"exported certificate holds {type(public).__name__}"

    scheme = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    def _open(ciphertext: str, padding_type: str):
        return data.decrypt_data(
            KeyIdentifier=arn,
            CipherText=ciphertext,
            DecryptionAttributes={"Asymmetric": {"PaddingType": padding_type}},
        )

    control = os.urandom(24)
    opened = _open(public.encrypt(control, scheme).hex().upper(), "OAEP_SHA256")["PlainText"]
    assert opened.upper() == control.hex().upper(), (
        f"control: OAEP_SHA256 decryption returned {opened!r}, expected {control.hex().upper()!r}"
    )

    secret = os.urandom(24)
    sealed = public.encrypt(secret, scheme).hex().upper()
    got = _refusal(lambda: _open(sealed, "OAEP_SHA1"))
    want = ("ValidationException", EXPECTED_MESSAGE)
    assert got == want, f"OAEP_SHA1 over SHA-256 ciphertext answered {got!r}, expected {want!r}"

    reopened = _open(sealed, "OAEP_SHA256")["PlainText"]
    assert reopened.upper() == secret.hex().upper(), (
        f"after the refusal, OAEP_SHA256 decryption returned {reopened!r}, "
        f"expected {secret.hex().upper()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
