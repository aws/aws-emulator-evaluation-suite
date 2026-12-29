"""decrypt-data-rsa-opens-ciphertext-sealed-under-exported-public-key."""
from __future__ import annotations

import base64
import os
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from behavioral_harness import tags

CHECK = 'decrypt-data-rsa-opens-ciphertext-sealed-under-exported-public-key'
GROUP = 'asymmetric-decryption'
SERVICES = ['payment-cryptography-data']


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


def _public_key(pc, arn: str) -> rsa.RSAPublicKey:
    """The RSA public key in the leaf certificate the control plane exports for ``arn``."""
    pem = base64.b64decode(pc.get_public_key_certificate(KeyIdentifier=arn)["KeyCertificate"])
    key = x509.load_pem_x509_certificate(pem).public_key()
    assert isinstance(key, rsa.RSAPublicKey), f"exported certificate holds {type(key).__name__}, not RSA"
    return key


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


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DecryptData under an RSA-2048 key pair opens bytes sealed outside AWS with the exported
    public key, under OAEP with SHA-256 and under PKCS#1 v1.5, returning the sealed plaintext.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/decrypt-data.html
    """
    pc = ctx.client("payment-cryptography")
    data = ctx.client("payment-cryptography-data")
    tag = ctx.unique_name("sim2real-behav-pcd-rsa-")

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

    public = _public_key(pc, arn)
    assert public.key_size == 2048, f"exported public key is {public.key_size} bits, expected 2048"

    sha256_oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    cases = (("OAEP_SHA256", sha256_oaep), ("PKCS1", padding.PKCS1v15()))
    for padding_type, scheme in cases:
        secret = os.urandom(32)
        sealed = public.encrypt(secret, scheme)
        opened = data.decrypt_data(
            KeyIdentifier=arn,
            CipherText=sealed.hex().upper(),
            DecryptionAttributes={"Asymmetric": {"PaddingType": padding_type}},
        )
        assert opened["KeyArn"] == arn, (
            f"{padding_type}: DecryptData named a key ARN other than the RSA key pair's "
            f"({len(opened['KeyArn'])} characters)"
        )
        assert opened["PlainText"].upper() == secret.hex().upper(), (
            f"{padding_type}: DecryptData returned {len(opened['PlainText'])} hex characters that differ "
            f"from the 64 sealed locally: got {opened['PlainText']!r}, expected {secret.hex().upper()!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
