"""register-certificate-naming-a-ca-that-did-not-sign-it-rejected."""
from __future__ import annotations

import datetime
import hashlib

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "register-certificate-naming-a-ca-that-did-not-sign-it-rejected"
GROUP = "certificates"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cert(common_name: str, key, signer_key, signer_name, *, ca: bool) -> x509.Certificate:
    """A two-day certificate for ``key``, signed by ``signer_key`` (self-signed when no name)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(signer_name if signer_name is not None else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(signer_key, hashes.SHA256())


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _register_ca(ctx, iot, cert: x509.Certificate) -> str:
    """Register ``cert`` as an active SNI_ONLY CA, schedule its retirement and check its id."""
    ca_id = iot.register_ca_certificate(
        caCertificate=_pem(cert),
        certificateMode="SNI_ONLY",
        setAsActive=True,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["certificateId"]

    def retire(cid=ca_id) -> None:
        iot.update_ca_certificate(certificateId=cid, newStatus="INACTIVE")
        iot.delete_ca_certificate(certificateId=cid)

    ctx.on_cleanup(_teardown(retire, "ResourceNotFoundException"))
    fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert ca_id == fingerprint, (
        f"CA certificate id is {len(ca_id)} chars and differs from the CA DER SHA-256 fingerprint"
    )
    return ca_id


def _listed_under(iot, ca_id: str) -> list[str]:
    pages = iot.get_paginator("list_certificates_by_ca").paginate(caCertificateId=ca_id)
    return [c["certificateId"] for page in pages for c in page["certificates"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterCertificate refuses a device certificate whose caCertificatePem is a registered CA
    that did not sign it, and registers nothing; naming the signing CA instead succeeds.
    """
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real-wrongca-")

    signer_key = ec.generate_private_key(ec.SECP256R1())
    signer = _cert(f"{stem}-signer", signer_key, signer_key, None, ca=True)
    other_key = ec.generate_private_key(ec.SECP256R1())
    other = _cert(f"{stem}-other", other_key, other_key, None, ca=True)
    signer_id = _register_ca(ctx, iot, signer)
    other_id = _register_ca(ctx, iot, other)

    device_key = ec.generate_private_key(ec.SECP256R1())
    device = _cert(f"{stem}-device", device_key, signer_key, signer.subject, ca=False)
    device_id = hashlib.sha256(device.public_bytes(serialization.Encoding.DER)).hexdigest()

    def retire_device(cid=device_id) -> None:
        iot.update_certificate(certificateId=cid, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cid)

    ctx.on_cleanup(_teardown(retire_device, "ResourceNotFoundException"))

    got = _error(
        lambda: iot.register_certificate(
            certificatePem=_pem(device), caCertificatePem=_pem(other), status="INACTIVE"
        )
    )
    expected = (
        "CertificateValidationException",
        "The issuer of the certificate did not match the subject of the provided CA certificate.",
    )
    assert got == expected, (
        f"naming a CA that did not sign the certificate gave {got!r}"
    )
    assert _listed_under(iot, other_id) == [], "the refused registration left a certificate under the named CA"
    code, message = _error(lambda: iot.describe_certificate(certificateId=device_id))
    assert code == "ResourceNotFoundException" and "does not exist" in message, (
        f"describing the refused certificate gave {code!r}, {message.replace(device_id, '<id>')!r}"
    )

    reg = iot.register_certificate(
        certificatePem=_pem(device), caCertificatePem=_pem(signer), status="INACTIVE"
    )
    assert reg["certificateId"] == device_id, "naming the signing CA registered a different certificate id"
    desc = iot.describe_certificate(certificateId=device_id)["certificateDescription"]
    assert desc["caCertificateId"] == signer_id, "the registered certificate is not linked to its signing CA"
    assert _listed_under(iot, signer_id) == [device_id], "the signing CA does not list exactly its one device"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
