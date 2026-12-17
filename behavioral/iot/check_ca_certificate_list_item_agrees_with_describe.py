"""ca-certificate-list-item-agrees-with-describe."""
from __future__ import annotations

import datetime
import hashlib
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "ca-certificate-list-item-agrees-with-describe"
GROUP = "ca-certificate"
SERVICES = ["iot"]

_MISSING = "Requested CA Certificate does not exist."


def _self_signed_ca(common_name: str) -> tuple[str, bytes]:
    """A self-signed CA certificate as (PEM text, DER bytes)."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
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
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode(),
        cert.public_bytes(serialization.Encoding.DER),
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _remove_ca(iot, cert_id: str) -> None:
    """Deactivate, then delete; only a missing CA certificate counts as already gone."""
    try:
        iot.update_ca_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_ca_certificate(certificateId=cert_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed(iot, cert_id: str) -> list[dict]:
    items = []
    for page in iot.get_paginator("list_ca_certificates").paginate():
        items.extend(c for c in page["certificates"] if c["certificateId"] == cert_id)
    return items


def _poll_listed(iot, cert_id: str, want_status: str | None) -> list[dict]:
    """Page ListCACertificates until the item shows ``want_status`` (None: until it is gone)."""
    deadline = time.monotonic() + 60
    while True:
        items = _listed(iot, cert_id)
        if want_status is None and not items:
            return items
        if want_status is not None and len(items) == 1 and items[0]["status"] == want_status:
            return items
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListCACertificates never settled on status {want_status!r}; last items {items!r}"
            )
        time.sleep(2)


def _agree(item: dict, desc: dict, stage: str) -> None:
    for field in ("certificateArn", "certificateId", "creationDate", "status"):
        assert item[field] == desc[field], (
            f"{stage}: ListCACertificates {field}={item[field]!r} but "
            f"DescribeCACertificate {field}={desc[field]!r}"
        )


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CA certificate's ListCACertificates item agrees with DescribeCACertificate on its ARN,
    id, creation date and status, before and after a status change; its id is the SHA-256 of
    its DER bytes, and once deleted it leaves the list and Describe answers not found.
    """
    iot = ctx.client("iot")
    pem, der = _self_signed_ca(ctx.unique_name("sim2real-ca-"))

    registered = iot.register_ca_certificate(
        caCertificate=pem,
        certificateMode="SNI_ONLY",
        setAsActive=False,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    cert_id = registered["certificateId"]
    ctx.on_cleanup(lambda cid=cert_id: _remove_ca(iot, cid))

    fingerprint = hashlib.sha256(der).hexdigest()
    assert cert_id == fingerprint, (
        f"certificateId {cert_id!r} is not the SHA-256 of the CA's DER bytes {fingerprint!r}"
    )

    desc = iot.describe_ca_certificate(certificateId=cert_id)["certificateDescription"]
    assert desc["certificateArn"] == registered["certificateArn"], (
        f"Describe ARN {desc['certificateArn']!r} differs from the registered ARN"
    )
    assert desc["status"] == "INACTIVE", f"registered with setAsActive=False, got {desc['status']!r}"
    assert desc["certificateMode"] == "SNI_ONLY", f"mode {desc['certificateMode']!r}"
    item = _poll_listed(iot, cert_id, "INACTIVE")[0]
    _agree(item, desc, "while INACTIVE")

    iot.update_ca_certificate(certificateId=cert_id, newStatus="ACTIVE")
    desc_active = iot.describe_ca_certificate(certificateId=cert_id)["certificateDescription"]
    assert desc_active["status"] == "ACTIVE", f"after activation Describe shows {desc_active['status']!r}"
    assert desc_active["creationDate"] == desc["creationDate"], (
        f"activation moved creationDate from {desc['creationDate']!r} to {desc_active['creationDate']!r}"
    )
    item_active = _poll_listed(iot, cert_id, "ACTIVE")[0]
    _agree(item_active, desc_active, "after activation")

    iot.update_ca_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_ca_certificate(certificateId=cert_id)
    gone = _refusal(lambda: iot.describe_ca_certificate(certificateId=cert_id))
    assert gone == ("ResourceNotFoundException", _MISSING), (
        f"Describe of the deleted CA certificate answered {gone!r}"
    )
    remaining = _poll_listed(iot, cert_id, None)
    assert remaining == [], f"deleted CA certificate still listed: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
