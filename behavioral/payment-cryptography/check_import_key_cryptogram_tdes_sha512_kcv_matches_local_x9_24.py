"""import-key-cryptogram-tdes-sha512-kcv-matches-local-x9-24."""
from __future__ import annotations

import base64
import os
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from behavioral_harness import tags

CHECK = "import-key-cryptogram-tdes-sha512-kcv-matches-local-x9-24"
GROUP = "key-exchange"
SERVICES = ["payment-cryptography"]


def _odd_parity(raw: bytes) -> bytes:
    """DES keys carry odd parity in the low bit of every byte."""
    out = bytearray()
    for b in raw:
        high = b & 0xFE
        out.append(high | (0 if bin(high).count("1") % 2 else 1))
    return bytes(out)


def _x9_24_kcv(key: bytes) -> str:
    """ANSI X9.24 check value: the first three bytes of the key encrypting one zero block."""
    # A double-length key K1|K2 is the triple-length key K1|K2|K1.
    enc = Cipher(TripleDES(key + key[:8]), modes.ECB()).encryptor()
    return (enc.update(bytes(8)) + enc.finalize())[:3].hex().upper()


def _schedule_deletion(pc, arn: str) -> None:
    """Put the key into DELETE_PENDING at the minimum window, and read that state back."""
    try:
        pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    after = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
    if after != "DELETE_PENDING":
        raise AssertionError(f"DeleteKey left {arn} in {after!r}, not DELETE_PENDING")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A double-length TDES key wrapped with RSA-OAEP SHA-512 under a 2048-bit import certificate
    imports with the ANSI X9.24 check value computed locally from the clear key.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-import.html
    """
    pc = ctx.client("payment-cryptography")

    params = pc.get_parameters_for_import(
        KeyMaterialType="KEY_CRYPTOGRAM", WrappingKeyAlgorithm="RSA_2048"
    )
    import_token = params["ImportToken"]
    assert re.fullmatch(r"import-token-[0-9a-zA-Z]{16,64}", import_token), (
        f"GetParametersForImport returned a token of unexpected shape: {import_token!r}"
    )
    wrapping_cert = x509.load_pem_x509_certificate(base64.b64decode(params["WrappingKeyCertificate"]))
    rsa_public = wrapping_cert.public_key()
    assert rsa_public.key_size == 2048, (
        f"an RSA_2048 import certificate carries a {rsa_public.key_size}-bit key"
    )

    tdes_key = _odd_parity(os.urandom(16))
    wrapped_hex = rsa_public.encrypt(
        tdes_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA512()), algorithm=hashes.SHA512(), label=None),
    ).hex().upper()
    key_attributes = {
        "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
        "KeyClass": "SYMMETRIC_KEY",
        "KeyAlgorithm": "TDES_2KEY",
        "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
    }
    created = pc.import_key(
        KeyMaterial={
            "KeyCryptogram": {
                "KeyAttributes": key_attributes,
                "Exportable": True,
                "WrappedKeyCryptogram": wrapped_hex,
                "ImportToken": import_token,
                "WrappingSpec": "RSA_OAEP_SHA_512",
            }
        },
        KeyCheckValueAlgorithm="ANSI_X9_24",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    key_arn = created["KeyArn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_deletion(pc, k))
    assert re.fullmatch(
        rf"arn:[^:]+:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}",
        key_arn,
    ), f"ImportKey answered a key ARN of unexpected shape: {key_arn!r}"

    local_kcv = _x9_24_kcv(tdes_key)
    assert (created["KeyCheckValue"], created["KeyCheckValueAlgorithm"]) == (local_kcv, "ANSI_X9_24"), (
        f"ImportKey answered KCV {created['KeyCheckValue']!r} by "
        f"{created['KeyCheckValueAlgorithm']!r}; X9.24 over the clear key gives {local_kcv!r}"
    )

    described = pc.get_key(KeyIdentifier=key_arn)["Key"]
    summary = (
        described["KeyOrigin"],
        described["KeyState"],
        described["KeyCheckValue"],
        described["Exportable"],
        described["KeyAttributes"]["KeyAlgorithm"],
        described["KeyAttributes"]["KeyModesOfUse"]["Encrypt"],
        described["KeyAttributes"]["KeyModesOfUse"]["Sign"],
    )
    assert summary == ("EXTERNAL", "CREATE_COMPLETE", local_kcv, True, "TDES_2KEY", True, False), (
        f"GetKey reported (origin, state, kcv, exportable, algorithm, encrypt, sign) = {summary!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
