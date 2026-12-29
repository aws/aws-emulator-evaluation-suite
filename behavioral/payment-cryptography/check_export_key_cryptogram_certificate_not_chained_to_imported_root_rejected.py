"""export-key-cryptogram-certificate-not-chained-to-imported-root-rejected."""
from __future__ import annotations

import base64
import datetime
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import cmac, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "export-key-cryptogram-certificate-not-chained-to-imported-root-rejected"
GROUP = "key-exchange"
SERVICES = ["payment-cryptography"]

_ROOT_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sim2real trust anchor")])
_LEAF_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sim2real key transport")])


def _signed(subject: x509.Name, public_key, signer, *, authority: bool) -> x509.Certificate:
    """A certificate issued under ``_ROOT_NAME`` and signed by ``signer``."""
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(_ROOT_NAME)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3))
        .add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not authority, content_commitment=False,
                key_encipherment=not authority, data_encipherment=False, key_agreement=False,
                key_cert_sign=authority, crl_sign=authority, encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(signer, hashes.SHA256())
    )


def _as_field(cert: x509.Certificate) -> str:
    """The API carries a certificate as base64 of its PEM encoding."""
    return base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode()


def _check_value(material: bytes) -> str:
    h = cmac.CMAC(algorithms.AES(material))
    h.update(bytes(16))
    return h.finalize()[:3].hex().upper()


def _pend_deletion(pc, arn: str) -> None:
    """Three-day DeleteKey, confirmed by GetKey reading DELETE_PENDING."""
    try:
        pc.delete_key(KeyIdentifier=arn, DeleteKeyInDays=3)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    state = pc.get_key(KeyIdentifier=arn)["Key"]["KeyState"]
    if state != "DELETE_PENDING":
        raise AssertionError(f"GetKey reads {state!r} for {arn} once DeleteKey returned")


def _export(pc, key_arn: str, root_arn: str, cert: x509.Certificate) -> dict:
    return pc.export_key(
        ExportKeyIdentifier=key_arn,
        KeyMaterial={
            "KeyCryptogram": {
                "CertificateAuthorityPublicKeyIdentifier": root_arn,
                "WrappingKeyCertificate": _as_field(cert),
                "WrappingSpec": "RSA_OAEP_SHA_256",
            }
        },
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ExportKey refuses to wrap a key under a certificate whose signature does not verify against
    the named imported root, though issuer and subject match; one signed by that root exports.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-export.html
    """
    pc = ctx.client("payment-cryptography")
    key_shape = rf"arn:[^:]+:payment-cryptography:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-zA-Z]{{16,64}}"

    anchor = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    impostor = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    transport = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    anchor_cert = _signed(_ROOT_NAME, anchor.public_key(), anchor, authority=True)

    imported = pc.import_key(
        KeyMaterial={
            "RootCertificatePublicKey": {
                "KeyAttributes": {
                    "KeyUsage": "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
                    "KeyClass": "PUBLIC_KEY",
                    "KeyAlgorithm": "RSA_4096",
                    "KeyModesOfUse": {"Verify": True},
                },
                "PublicKeyCertificate": _as_field(anchor_cert),
            }
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    anchor_arn = imported["KeyArn"]
    ctx.on_cleanup(lambda a=anchor_arn: _pend_deletion(pc, a))
    assert re.fullmatch(key_shape, anchor_arn), f"root certificate import answered {anchor_arn!r}"

    working = pc.create_key(
        KeyAttributes={
            "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyAlgorithm": "AES_128",
            "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
        },
        Exportable=True,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    working_arn = working["KeyArn"]
    ctx.on_cleanup(lambda a=working_arn: _pend_deletion(pc, a))
    assert re.fullmatch(key_shape, working_arn), f"CreateKey answered {working_arn!r}"

    forged = _signed(_LEAF_NAME, transport.public_key(), impostor, authority=False)
    try:
        leaked = _export(pc, working_arn, anchor_arn, forged)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"ExportKey wrapped the key under an unchained certificate: {leaked!r}")
    assert refusal == (
        "ValidationException",
        "PublicKey certificate verification failed: CertificateValidationFailedError",
    ), f"the unchained certificate drew {refusal!r}"

    still = pc.get_key(KeyIdentifier=working_arn)["Key"]
    assert (still["KeyState"], still["Exportable"]) == ("CREATE_COMPLETE", True), (
        f"after the refused export the key reads state/exportable {(still['KeyState'], still['Exportable'])!r}"
    )

    genuine = _signed(_LEAF_NAME, transport.public_key(), anchor, authority=False)
    material = _export(pc, working_arn, anchor_arn, genuine)["WrappedKey"]["KeyMaterial"]
    unwrapped = transport.decrypt(
        bytes.fromhex(material),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    assert _check_value(unwrapped) == still["KeyCheckValue"], (
        f"the control export unwraps to KCV {_check_value(unwrapped)!r}; "
        f"the key's KCV is {still['KeyCheckValue']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
