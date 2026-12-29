"""import-key-cryptogram-wrapped-under-foreign-rsa-key-rejected."""
from __future__ import annotations

import base64
import os
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import cmac, hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import algorithms

from behavioral_harness import tags

CHECK = "import-key-cryptogram-wrapped-under-foreign-rsa-key-rejected"
GROUP = "key-exchange"
SERVICES = ["payment-cryptography"]

_OAEP_256 = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_ATTRIBUTES = {
    "KeyUsage": "TR31_K0_KEY_ENCRYPTION_KEY",
    "KeyClass": "SYMMETRIC_KEY",
    "KeyAlgorithm": "AES_128",
    "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
}


def _kcv(key: bytes) -> str:
    """First three bytes of AES-CMAC over a zero block."""
    c = cmac.CMAC(algorithms.AES(key))
    c.update(bytes(16))
    return c.finalize()[:3].hex().upper()


def _delete_pending(pc, arn: str) -> None:
    """DeleteKey at three days, then require GetKey to show DELETE_PENDING."""
    try:
        pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    seen = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
    if seen != "DELETE_PENDING":
        raise AssertionError(f"after DeleteKey the key {arn} reads {seen!r}")


def _import(pc, token: str, cryptogram_hex: str) -> dict:
    return pc.import_key(
        KeyMaterial={
            "KeyCryptogram": {
                "KeyAttributes": _ATTRIBUTES,
                "Exportable": False,
                "WrappedKeyCryptogram": cryptogram_hex,
                "ImportToken": token,
                "WrappingSpec": "RSA_OAEP_SHA_256",
            }
        },
        KeyCheckValueAlgorithm="CMAC",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]


def _listed_kcvs(pc, ctx) -> dict:
    """KeyArn to KCV for every CREATE_COMPLETE key ListKeys reports, paged to the end."""
    found, token = {}, None
    while (ctx.time_left() or 900.0) > 30:
        page = pc.list_keys(KeyState="CREATE_COMPLETE", **({"NextToken": token} if token else {}))
        found.update({k["KeyArn"]: k["KeyCheckValue"] for k in page["Keys"]})
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ran out of time paging ListKeys")


def _listing_with(pc, ctx, arn: str) -> dict:
    """Poll ListKeys until it shows ``arn``; a new key may take a moment to be listed."""
    for _ in range(10):
        listing = _listed_kcvs(pc, ctx)
        if arn in listing:
            return listing
        time.sleep(2)
    raise AssertionError(f"ListKeys never showed the key the control import created: {arn}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ImportKey refuses a key cryptogram encrypted under an RSA key other than the import
    certificate's, creates no key, and the same token then imports the key wrapped correctly.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-import.html
    """
    pc = ctx.client("payment-cryptography")
    params = pc.get_parameters_for_import(
        KeyMaterialType="KEY_CRYPTOGRAM", WrappingKeyAlgorithm="RSA_4096"
    )
    token = params["ImportToken"]
    assert re.fullmatch(r"import-token-[0-9a-zA-Z]{16,64}", token), f"token shape: {token!r}"
    import_cert = x509.load_pem_x509_certificate(base64.b64decode(params["WrappingKeyCertificate"]))

    stray_key = os.urandom(16)
    foreign_public = rsa.generate_private_key(public_exponent=65537, key_size=4096).public_key()
    stray_cryptogram = foreign_public.encrypt(stray_key, _OAEP_256).hex().upper()
    try:
        accepted = _import(pc, token, stray_cryptogram)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda a=accepted["KeyArn"]: _delete_pending(pc, a))
        raise AssertionError(f"a cryptogram under a foreign RSA key was imported: {accepted!r}")
    assert refusal == (
        "ValidationException",
        "KeyBlock data in the imported payload is invalid.",
    ), f"the foreign cryptogram was refused with {refusal!r}"

    good_key = os.urandom(16)
    good_cryptogram = import_cert.public_key().encrypt(good_key, _OAEP_256).hex().upper()
    created = _import(pc, token, good_cryptogram)
    arn = created["KeyArn"]
    ctx.on_cleanup(lambda a=arn: _delete_pending(pc, a))
    assert re.fullmatch(
        rf"arn:[^:]+:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}",
        arn,
    ), f"the control import answered ARN {arn!r}"
    assert (created["KeyOrigin"], created["KeyCheckValue"]) == ("EXTERNAL", _kcv(good_key)), (
        f"the control import answered origin and KCV {(created['KeyOrigin'], created['KeyCheckValue'])!r}"
    )

    listing = _listing_with(pc, ctx, arn)
    assert listing[arn] == _kcv(good_key), (
        f"ListKeys reports KCV {listing[arn]!r} for the control key, expected {_kcv(good_key)!r}"
    )
    matches = sorted(a for a, v in listing.items() if v == _kcv(stray_key))
    assert matches == [], f"keys whose KCV matches the refused material are listed: {matches!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
