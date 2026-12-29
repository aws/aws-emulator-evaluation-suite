"""export-key-cryptogram-unwraps-to-source-check-value."""
from __future__ import annotations

import base64
import datetime as dt
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import cmac, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "export-key-cryptogram-unwraps-to-source-check-value"
GROUP = "key-exchange"
SERVICES = ["payment-cryptography"]


def _cmac_check_value(material: bytes) -> str:
    """Key check value of an AES key: CMAC over a zero block, leading three bytes."""
    tag = cmac.CMAC(algorithms.AES(material))
    tag.update(bytes(16))
    return tag.finalize()[:3].hex().upper()


def _certificate(subject_cn, public_key, signer_key, issuer_cn, *, ca: bool) -> x509.Certificate:
    """An X.509 certificate for ``public_key`` signed by ``signer_key``, valid for one day."""
    now = dt.datetime.now(dt.timezone.utc)
    usage = x509.KeyUsage(
        digital_signature=ca, content_commitment=False, key_encipherment=not ca,
        data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
        encipher_only=False, decipher_only=False,
    )
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AnyCompany"),
                                 x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AnyCompany"),
                                x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .sign(signer_key, hashes.SHA256())
    )


def _b64_pem(cert: x509.Certificate) -> str:
    return base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode()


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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExportKey with a KeyCryptogram wraps the key under the caller's certificate so that the
    caller's private key unwraps exactly the material whose CMAC check value the key reports.

    Reference: https://docs.aws.amazon.com/payment-cryptography/latest/userguide/keys-export.html
    """
    pc = ctx.client("payment-cryptography")
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    root_cert = _certificate("Example Corp Root", root_key.public_key(), root_key,
                             "Example Corp Root", ca=True)
    receiver_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    receiver_cert = _certificate("Example Corp Receiver", receiver_key.public_key(), root_key,
                                 "Example Corp Root", ca=False)

    root = pc.import_key(
        KeyMaterial={"RootCertificatePublicKey": {
            "KeyAttributes": {
                "KeyUsage": "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
                "KeyClass": "PUBLIC_KEY",
                "KeyAlgorithm": "RSA_4096",
                "KeyModesOfUse": {"Verify": True},
            },
            "PublicKeyCertificate": _b64_pem(root_cert),
        }},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    root_arn = root["KeyArn"]
    ctx.on_cleanup(lambda a=root_arn: _retire_key(pc, a))
    assert root["KeyOrigin"] == "EXTERNAL", (
        f"the imported root certificate reports origin {root['KeyOrigin']!r}, expected 'EXTERNAL'"
    )

    source = pc.create_key(
        KeyAttributes={
            "KeyUsage": "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            "KeyClass": "SYMMETRIC_KEY",
            "KeyAlgorithm": "AES_128",
            "KeyModesOfUse": {"Encrypt": True, "Decrypt": True, "Wrap": True, "Unwrap": True},
        },
        Exportable=True,
        KeyCheckValueAlgorithm="CMAC",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Key"]
    source_arn = source["KeyArn"]
    ctx.on_cleanup(lambda a=source_arn: _retire_key(pc, a))
    assert re.fullmatch(r"[0-9A-F]{6}", source["KeyCheckValue"]), (
        f"source key check value has shape {source['KeyCheckValue']!r}, expected six hex digits"
    )

    wrapped = pc.export_key(
        ExportKeyIdentifier=source_arn,
        KeyMaterial={"KeyCryptogram": {
            "CertificateAuthorityPublicKeyIdentifier": root_arn,
            "WrappingKeyCertificate": _b64_pem(receiver_cert),
            "WrappingSpec": "RSA_OAEP_SHA_256",
        }},
    )["WrappedKey"]
    assert wrapped["WrappedKeyMaterialFormat"] == "KEY_CRYPTOGRAM", (
        f"export format is {wrapped['WrappedKeyMaterialFormat']!r}, expected 'KEY_CRYPTOGRAM'"
    )
    cryptogram = wrapped["KeyMaterial"]
    assert re.fullmatch(r"[0-9A-F]{1024}", cryptogram), (
        f"cryptogram is {len(cryptogram)} characters, expected 1024 hex digits for RSA-4096"
    )

    material = receiver_key.decrypt(
        bytes.fromhex(cryptogram),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    assert len(material) == 16, f"unwrapped {len(material)} bytes, expected an AES-128 key"
    assert _cmac_check_value(material) == source["KeyCheckValue"], (
        f"the unwrapped material has check value {_cmac_check_value(material)!r}, but the source "
        f"key reports {source['KeyCheckValue']!r}"
    )
    fetched = pc.get_key(KeyIdentifier=source_arn)["Key"]
    assert fetched["KeyCheckValue"] == source["KeyCheckValue"], (
        f"GetKey check value {fetched['KeyCheckValue']!r} differs from CreateKey's "
        f"{source['KeyCheckValue']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
