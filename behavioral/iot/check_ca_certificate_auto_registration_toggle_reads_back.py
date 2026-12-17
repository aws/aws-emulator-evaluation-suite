"""ca-certificate-auto-registration-toggle-reads-back."""
from __future__ import annotations

import datetime
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "ca-certificate-auto-registration-toggle-reads-back"
GROUP = "ca-certificates"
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


def _self_signed_ca(common_name: str) -> str:
    """PEM of a fresh self-signed CA certificate whose key exists only in this process."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Devices"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _describe(iot, cid: str) -> dict:
    return iot.describe_ca_certificate(certificateId=cid)["certificateDescription"]


@tags(
    "axis:happy-path", "cap:c1", "concern:representation", "plane:control",
)
def run(ctx) -> None:
    """UpdateCACertificate with newAutoRegistrationStatus ENABLE turns a registered CA's
    autoRegistrationStatus to ENABLE, DISABLE turns it back, and its status is left alone.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/manage-your-CA-certs.html
    """
    iot = ctx.client("iot")
    pem = _self_signed_ca(ctx.unique_name("sim2real-ca-"))
    reg = iot.register_ca_certificate(
        caCertificate=pem,
        certificateMode="SNI_ONLY",
        setAsActive=False,
        allowAutoRegistration=False,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    cid = reg["certificateId"]
    assert re.fullmatch(r"[0-9a-f]{64}", cid), f"certificateId is not 64 hex characters ({len(cid)})"
    assert re.fullmatch(rf"arn:aws:iot:[a-z0-9-]+:\d{{12}}:cacert/{cid}", reg["certificateArn"]), (
        "certificateArn does not have the arn:aws:iot:<region>:<account>:cacert/<certificateId> shape"
    )

    def _delete() -> None:
        if _describe(iot, cid)["status"] != "INACTIVE":
            iot.update_ca_certificate(certificateId=cid, newStatus="INACTIVE")
        iot.delete_ca_certificate(certificateId=cid)

    ctx.on_cleanup(_teardown(_delete, "ResourceNotFoundException"))

    before = _describe(iot, cid)
    assert before["autoRegistrationStatus"] == "DISABLE", (
        f"a CA registered without auto-registration reads {before['autoRegistrationStatus']!r}"
    )
    assert before["certificateMode"] == "SNI_ONLY", (
        f"the CA was registered as SNI_ONLY but reads {before.get('certificateMode')!r}"
    )
    assert before["status"] == "INACTIVE", f"the CA reads status {before['status']!r}"

    iot.update_ca_certificate(certificateId=cid, newAutoRegistrationStatus="ENABLE")
    enabled = _describe(iot, cid)
    assert enabled["autoRegistrationStatus"] == "ENABLE", (
        f"after ENABLE the CA reads autoRegistrationStatus {enabled['autoRegistrationStatus']!r}"
    )
    assert enabled["status"] == "INACTIVE", (
        f"changing only auto-registration moved the CA status to {enabled['status']!r}"
    )
    assert enabled["certificatePem"].strip() == pem.strip(), "the CA's stored PEM changed"

    iot.update_ca_certificate(certificateId=cid, newAutoRegistrationStatus="DISABLE")
    disabled = _describe(iot, cid)
    assert disabled["autoRegistrationStatus"] == "DISABLE", (
        f"after DISABLE the CA reads autoRegistrationStatus {disabled['autoRegistrationStatus']!r}"
    )

    iot.update_ca_certificate(certificateId=cid, newAutoRegistrationStatus="ENABLE")
    listed = {
        c["certificateId"]: c["status"]
        for page in iot.get_paginator("list_ca_certificates").paginate()
        for c in page["certificates"]
    }
    assert listed.get(cid) == "INACTIVE", (
        f"ListCACertificates shows the CA with status {listed.get(cid)!r}, expected 'INACTIVE'"
    )
    final = _describe(iot, cid)
    assert final["autoRegistrationStatus"] == "ENABLE", (
        f"re-enabling left autoRegistrationStatus {final['autoRegistrationStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
