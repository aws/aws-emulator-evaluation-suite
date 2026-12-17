"""register-certificate-pem-and-status-read-back-through-describe-certificate."""
from __future__ import annotations

import datetime
import hashlib

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "register-certificate-pem-and-status-read-back-through-describe-certificate"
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


def _issue(subject: str, issuer_key, issuer_name, key, *, is_ca: bool) -> x509.Certificate:
    """An X.509 certificate for ``key`` named ``subject``, signed by ``issuer_key``."""
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name or name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA256())
    )


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _retire_ca(iot, ca_id: str) -> None:
    iot.update_ca_certificate(certificateId=ca_id, newStatus="INACTIVE")
    iot.delete_ca_certificate(certificateId=ca_id)


def _retire_cert(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A device certificate registered under its CA reads back from DescribeCertificate with the
    PEM and status it was given, linked to that CA, under an id that is the SHA-256 of its DER.
    """
    iot = ctx.client("iot")
    tag = ctx.unique_name("sim2real-regcert-")

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = _issue(f"{tag}-ca", ca_key, None, ca_key, is_ca=True)
    ca_pem = _pem(ca_cert)
    ca = iot.register_ca_certificate(
        caCertificate=ca_pem,
        certificateMode="SNI_ONLY",
        setAsActive=True,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ca_id = ca["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_ca(iot, ca_id), "ResourceNotFoundException"))
    ca_fingerprint = hashlib.sha256(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert ca_id == ca_fingerprint, (
        f"CA certificate id is {len(ca_id)} chars and differs from the CA DER SHA-256 fingerprint"
    )
    assert ca["certificateArn"] == f"arn:aws:iot:{ctx.region}:{ctx.account}:cacert/{ca_id}", (
        "RegisterCACertificate answered an ARN that is not the cacert ARN of its own id"
    )

    dev_key = ec.generate_private_key(ec.SECP256R1())
    dev_cert = _issue(f"{tag}-device", ca_key, ca_cert.subject, dev_key, is_ca=False)
    dev_pem = _pem(dev_cert)
    reg = iot.register_certificate(certificatePem=dev_pem, caCertificatePem=ca_pem, status="INACTIVE")
    cert_id = reg["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_cert(iot, cert_id), "ResourceNotFoundException"))

    fingerprint = hashlib.sha256(dev_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert cert_id == fingerprint, (
        f"certificate id is {len(cert_id)} chars and differs from the DER SHA-256 fingerprint"
    )
    assert reg["certificateArn"] == f"arn:aws:iot:{ctx.region}:{ctx.account}:cert/{cert_id}", (
        "RegisterCertificate answered an ARN that is not the cert ARN of its own id"
    )

    desc = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]
    assert desc["certificateId"] == cert_id, "DescribeCertificate names a different certificate id"
    assert desc["certificateArn"] == reg["certificateArn"], "DescribeCertificate ARN differs from the register answer"
    assert desc["status"] == "INACTIVE", f"status read back as {desc['status']!r}, registered INACTIVE"
    read_pem = x509.load_pem_x509_certificate(desc["certificatePem"].encode())
    assert read_pem == dev_cert, "certificatePem read back is not the certificate that was registered"
    assert desc["caCertificateId"] == ca_id, "caCertificateId does not name the CA that signed the certificate"
    assert desc["certificateMode"] == "SNI_ONLY", (
        f"certificateMode read back as {desc['certificateMode']!r}; it takes its signing CA's SNI_ONLY"
    )

    pages = iot.get_paginator("list_certificates_by_ca").paginate(caCertificateId=ca_id)
    under_ca = {c["certificateId"]: c["status"] for page in pages for c in page["certificates"]}
    assert under_ca == {cert_id: "INACTIVE"}, (
        f"ListCertificatesByCA lists {len(under_ca)} certificate(s) with statuses {sorted(under_ca.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
