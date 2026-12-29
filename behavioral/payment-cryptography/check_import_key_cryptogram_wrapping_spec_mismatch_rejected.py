"""import-key-cryptogram-wrapping-spec-mismatch-rejected."""
from __future__ import annotations

import base64
import os
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import cmac, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import algorithms

from behavioral_harness import tags

CHECK = "import-key-cryptogram-wrapping-spec-mismatch-rejected"
GROUP = "key-exchange"
SERVICES = ["payment-cryptography"]


def _check_value(key: bytes) -> str:
    """AES-CMAC of sixteen zero bytes, first three bytes in upper-case hex."""
    c = cmac.CMAC(algorithms.AES(key))
    c.update(b"\x00" * 16)
    return c.finalize()[:3].hex().upper()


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


def _keys_with_check_value(pc, kcv: str) -> list:
    """Every listed key carrying check value ``kcv``, paged to the end."""
    hits = []
    for page in pc.get_paginator("list_keys").paginate():
        hits.extend(k["KeyArn"] for k in page["Keys"] if k.get("KeyCheckValue") == kcv)
    return hits


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A cryptogram wrapped with RSA-OAEP SHA-256 but declared as RSA_OAEP_SHA_512 is refused and
    imports nothing; the same cryptogram and token declared as SHA-256 then import.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-import.html
    """
    pc = ctx.client("payment-cryptography")
    params = pc.get_parameters_for_import(KeyMaterialType="KEY_CRYPTOGRAM",
                                          WrappingKeyAlgorithm="RSA_3072")
    token = params["ImportToken"]
    assert token.startswith("import-token-"), f"import token has prefix {token[:13]!r}"
    public = x509.load_pem_x509_certificate(
        base64.b64decode(params["WrappingKeyCertificate"])).public_key()

    material = os.urandom(16)
    kcv = _check_value(material)
    cryptogram = public.encrypt(
        material,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    ).hex().upper()

    def _import(spec: str) -> dict:
        return pc.import_key(
            KeyMaterial={"KeyCryptogram": {
                "KeyAttributes": {
                    "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
                    "KeyClass": "SYMMETRIC_KEY",
                    "KeyAlgorithm": "AES_128",
                    "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True,
                                      "Unwrap": True},
                },
                "Exportable": False,
                "WrappedKeyCryptogram": cryptogram,
                "ImportToken": token,
                "WrappingSpec": spec,
            }},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Key"]

    try:
        stray = _import("RSA_OAEP_SHA_512")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda a=stray["KeyArn"]: _retire_key(pc, a))
        raise AssertionError(
            f"a SHA-256 cryptogram declared as RSA_OAEP_SHA_512 imported, check value "
            f"{stray['KeyCheckValue']!r}"
        )
    want = ("ValidationException", "KeyBlock data in the imported payload is invalid.")
    assert got == want, f"the mismatched wrapping spec was refused with {got!r}, expected {want!r}"

    leaked = _keys_with_check_value(pc, kcv)
    assert leaked == [], f"{len(leaked)} key(s) with the refused material's check value exist"

    imported = _import("RSA_OAEP_SHA_256")
    ctx.on_cleanup(lambda a=imported["KeyArn"]: _retire_key(pc, a))
    assert imported["KeyCheckValue"] == kcv, (
        f"the control import reports check value {imported['KeyCheckValue']!r}, expected {kcv!r}"
    )
    assert imported["KeyState"] == "CREATE_COMPLETE", (
        f"the control import is in state {imported['KeyState']!r}, expected 'CREATE_COMPLETE'"
    )

    # The same scan must see a key with this check value once one exists; the listing may lag.
    seen = _keys_with_check_value(pc, kcv)
    for _ in range(15):
        left = ctx.time_left()
        if seen or (left is not None and left < 20):
            break
        time.sleep(2)
        seen = _keys_with_check_value(pc, kcv)
    assert seen == [imported["KeyArn"]], (
        f"ListKeys shows {len(seen)} key(s) with the imported material's check value, expected "
        f"exactly the control import"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
