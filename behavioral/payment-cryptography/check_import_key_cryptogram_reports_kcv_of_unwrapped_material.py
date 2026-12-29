"""import-key-cryptogram-reports-kcv-of-unwrapped-material."""
from __future__ import annotations

import base64
import os
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import cmac, hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import algorithms

from behavioral_harness import tags

CHECK = "import-key-cryptogram-reports-kcv-of-unwrapped-material"
GROUP = "key-exchange"
SERVICES = ["payment-cryptography"]

_ALL_MODES = ("Decrypt", "DeriveKey", "Encrypt", "Generate", "NoRestrictions", "Sign",
              "Unwrap", "Verify", "Wrap")


def _aes_cmac_kcv(key: bytes) -> str:
    """The three leading bytes of AES-CMAC over one zero block, as upper-case hex."""
    mac = cmac.CMAC(algorithms.AES(key))
    mac.update(bytes(16))
    return mac.finalize()[:3].hex().upper()


def _pem_cert(b64_pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(base64.b64decode(b64_pem))


def _retire_key(pc, arn: str) -> None:
    """Schedule the key for deletion at the shortest window and read it back as pending."""
    try:
        pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if code != "ConflictException":
            raise
    state = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
    if state != "DELETE_PENDING":
        raise AssertionError(f"key left in state {state!r} after DeleteKey, not DELETE_PENDING")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An AES-128 key RSA-OAEP-wrapped under the import certificate becomes an EXTERNAL key whose
    KeyCheckValue is the CMAC check value of exactly the bytes the caller wrapped.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-import.html
    """
    pc = ctx.client("payment-cryptography")

    params = pc.get_parameters_for_import(KeyMaterialType="KEY_CRYPTOGRAM",
                                          WrappingKeyAlgorithm="RSA_4096")
    token = params["ImportToken"]
    assert re.fullmatch(r"import-token-[0-9a-zA-Z]{16,64}", token), (
        f"import token has an unexpected shape: {token[:13]!r}... ({len(token)} chars)"
    )
    assert params["WrappingKeyAlgorithm"] == "RSA_4096", (
        f"asked for RSA_4096 wrapping, got {params['WrappingKeyAlgorithm']!r}"
    )
    leaf = _pem_cert(params["WrappingKeyCertificate"])
    issuer = _pem_cert(params["WrappingKeyCertificateChain"])
    leaf.verify_directly_issued_by(issuer)
    wrapping_key = leaf.public_key()
    assert isinstance(wrapping_key, rsa.RSAPublicKey) and wrapping_key.key_size == 4096, (
        f"wrapping certificate carries {type(wrapping_key).__name__} "
        f"of {getattr(wrapping_key, 'key_size', None)!r} bits, expected RSA 4096"
    )

    clear_key = os.urandom(16)
    expected_kcv = _aes_cmac_kcv(clear_key)
    cryptogram = wrapping_key.encrypt(
        clear_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(),
                     label=None),
    ).hex().upper()

    modes = {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True}
    attributes = {
        "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
        "KeyClass": "SYMMETRIC_KEY",
        "KeyAlgorithm": "AES_128",
        "KeyModesOfUse": modes,
    }
    imported = pc.import_key(
        KeyMaterial={"KeyCryptogram": {
            "KeyAttributes": attributes,
            "Exportable": False,
            "WrappedKeyCryptogram": cryptogram,
            "ImportToken": token,
            "WrappingSpec": "RSA_OAEP_SHA_256",
        }},
        KeyCheckValueAlgorithm="CMAC",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    arn = imported["KeyArn"]
    ctx.on_cleanup(lambda a=arn: _retire_key(pc, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-z]{{16,64}}",
        arn,
    ), f"imported key ARN has an unexpected shape ({len(arn)} chars)"

    assert imported["KeyOrigin"] == "EXTERNAL", (
        f"an imported key reported origin {imported['KeyOrigin']!r}, expected 'EXTERNAL'"
    )
    assert imported["KeyState"] == "CREATE_COMPLETE", (
        f"imported key is in state {imported['KeyState']!r}, expected 'CREATE_COMPLETE'"
    )
    assert imported["KeyCheckValueAlgorithm"] == "CMAC", (
        f"KeyCheckValueAlgorithm is {imported['KeyCheckValueAlgorithm']!r}, expected 'CMAC'"
    )
    assert imported["KeyCheckValue"] == expected_kcv, (
        f"KeyCheckValue {imported['KeyCheckValue']!r} is not the CMAC check value "
        f"{expected_kcv!r} of the wrapped key material"
    )

    fetched = pc.get_key(KeyIdentifier=arn)["Key"]
    want_attributes = {**attributes,
                       "KeyModesOfUse": {m: modes.get(m, False) for m in _ALL_MODES}}
    assert fetched["KeyAttributes"] == want_attributes, (
        f"GetKey KeyAttributes {fetched['KeyAttributes']!r}, expected the supplied {want_attributes!r}"
    )
    assert fetched["KeyCheckValue"] == expected_kcv, (
        f"GetKey KeyCheckValue {fetched['KeyCheckValue']!r}, expected {expected_kcv!r}"
    )
    assert fetched["Exportable"] is False and fetched["KeyOrigin"] == "EXTERNAL", (
        f"GetKey reports Exportable={fetched['Exportable']!r}, KeyOrigin={fetched['KeyOrigin']!r}; "
        f"expected False and 'EXTERNAL'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
