"""register-ca-allow-auto-registration-sets-status."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "register-ca-allow-auto-registration-sets-status"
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
    """A fresh self-signed CA certificate in PEM, unique per run by its subject and key."""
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


def _retire_ca(iot, ca_id: str) -> None:
    iot.update_ca_certificate(certificateId=ca_id, newStatus="INACTIVE")
    iot.delete_ca_certificate(certificateId=ca_id)


def _listed(iot, ids: set[str]) -> dict[str, str]:
    """Status of each of ``ids`` as ListCACertificates reports it, across every page."""
    seen: dict[str, str] = {}
    for page in iot.get_paginator("list_ca_certificates").paginate():
        for ca in page["certificates"]:
            if ca["certificateId"] in ids:
                seen[ca["certificateId"]] = ca["status"]
    return seen


def _settle(read, want, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``want``; fail naming the last value once the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} stayed {got!r}, expected {want!r} within {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CA registered with allowAutoRegistration reads back autoRegistrationStatus ENABLE while
    its twin registered without it reads DISABLE; UpdateCACertificate then turns the twin on.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_RegisterCACertificate.html
    """
    iot = ctx.client("iot")
    label = ctx.unique_name("sim2real-ca-")
    auto_pem = _self_signed_ca(f"{label}-auto")
    plain_pem = _self_signed_ca(f"{label}-plain")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    auto = iot.register_ca_certificate(
        caCertificate=auto_pem, setAsActive=True, allowAutoRegistration=True,
        certificateMode="SNI_ONLY", tags=tag,
    )
    auto_id = auto["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_ca(iot, auto_id), "ResourceNotFoundException"))

    plain = iot.register_ca_certificate(
        caCertificate=plain_pem, setAsActive=True, certificateMode="SNI_ONLY", tags=tag,
    )
    plain_id = plain["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire_ca(iot, plain_id), "ResourceNotFoundException"))

    assert auto_id != plain_id, "two distinct CA certificates were given one certificateId"

    ids = {"auto": auto_id, "plain": plain_id}

    def fields(role: str) -> dict:
        desc = iot.describe_ca_certificate(certificateId=ids[role])["certificateDescription"]
        return {k: desc[k] for k in ("autoRegistrationStatus", "status", "certificateMode")}

    _settle(
        lambda: {role: fields(role) for role in ids},
        {
            "auto": {"autoRegistrationStatus": "ENABLE", "status": "ACTIVE", "certificateMode": "SNI_ONLY"},
            "plain": {"autoRegistrationStatus": "DISABLE", "status": "ACTIVE", "certificateMode": "SNI_ONLY"},
        },
        "the two CAs as DescribeCACertificate reads them",
    )
    stored = iot.describe_ca_certificate(certificateId=auto_id)["certificateDescription"]["certificatePem"]
    assert stored.strip() == auto_pem.strip(), (
        "the auto CA's stored certificatePem differs from the PEM that was registered"
    )

    def listed_by_role() -> dict:
        seen = _listed(iot, set(ids.values()))
        return {role: seen.get(cid) for role, cid in ids.items()}

    _settle(listed_by_role, {"auto": "ACTIVE", "plain": "ACTIVE"},
            "the two CAs' statuses in ListCACertificates")

    iot.update_ca_certificate(certificateId=plain_id, newAutoRegistrationStatus="ENABLE")
    _settle(
        lambda: fields("plain"),
        {"autoRegistrationStatus": "ENABLE", "status": "ACTIVE", "certificateMode": "SNI_ONLY"},
        "the plain CA after UpdateCACertificate enabled auto-registration",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
