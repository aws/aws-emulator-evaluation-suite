"""register-certificate-without-ca-id-is-der-sha256."""
from __future__ import annotations

import datetime
import hashlib
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "register-certificate-without-ca-id-is-der-sha256"
GROUP = "certificates"
SERVICES = ["iot"]


def _self_signed(common_name: str) -> x509.Certificate:
    """A fresh P-256 self-signed device certificate, valid from a day ago for two days."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _remove_certificate(iot, cert_id: str) -> None:
    """Deactivate, then delete; only the certificate's own not-found means it is gone."""
    try:
        status = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]["status"]
        if status == "ACTIVE":
            iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed_ids(iot) -> set[str]:
    ids: set[str] = set()
    for page in iot.get_paginator("list_certificates").paginate(PaginationConfig={"PageSize": 250}):
        ids.update(c["certificateId"] for c in page["certificates"])
    return ids


def _poll_listed(ctx, iot, cert_id: str, present: bool) -> set[str]:
    """List until the certificate's membership matches ``present``; raise on the deadline."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60))
    while True:
        ids = _listed_ids(iot)
        if (cert_id in ids) == present:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListCertificates membership of the registered id never became {present!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A certificate registered without a CA is keyed by the SHA-256 of its DER bytes, reads back
    byte-identical with its own validity in SNI_ONLY mode, lists, and is gone once deleted.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_RegisterCertificateWithoutCA.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/x509-client-certs.html
    """
    iot = ctx.client("iot")
    cert = _self_signed(ctx.unique_name("sim2real-noca-"))
    der = cert.public_bytes(serialization.Encoding.DER)
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    expected_id = hashlib.sha256(der).hexdigest()

    out = iot.register_certificate_without_ca(certificatePem=pem, status="ACTIVE")
    cert_id = out["certificateId"]
    ctx.on_cleanup(lambda cid=cert_id: _remove_certificate(iot, cid))
    assert re.fullmatch(r"[0-9a-f]{64}", cert_id), f"certificateId shape: {len(cert_id)} chars"
    assert cert_id == expected_id, (
        "certificateId is not the lowercase hex SHA-256 of the certificate's DER encoding"
    )
    want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:cert/{expected_id}"
    assert out["certificateArn"] == want_arn, (
        f"certificateArn does not have the form arn:aws:iot:<region>:<account>:cert/<id> "
        f"(length {len(out['certificateArn'])})"
    )

    desc = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]
    assert desc["certificateId"] == cert_id, "DescribeCertificate returned another certificateId"
    assert desc["certificateArn"] == want_arn, "DescribeCertificate returned another certificateArn"
    assert desc["status"] == "ACTIVE", f"status after registering ACTIVE: {desc['status']!r}"
    assert desc["certificateMode"] == "SNI_ONLY", (
        f"a certificate registered without a CA reads certificateMode {desc['certificateMode']!r}"
    )
    assert "caCertificateId" not in desc, (
        f"a certificate registered without a CA carries caCertificateId (keys {sorted(desc)!r})"
    )
    assert desc["ownedBy"] == ctx.account, "ownedBy is not the registering account"
    stored = x509.load_pem_x509_certificate(desc["certificatePem"].encode())
    assert stored.public_bytes(serialization.Encoding.DER) == der, (
        "certificatePem read back does not decode to the registered certificate's DER bytes"
    )
    validity = desc["validity"]
    assert validity["notBefore"].timestamp() == cert.not_valid_before_utc.timestamp(), (
        f"validity.notBefore {validity['notBefore']!r} != {cert.not_valid_before_utc!r}"
    )
    assert validity["notAfter"].timestamp() == cert.not_valid_after_utc.timestamp(), (
        f"validity.notAfter {validity['notAfter']!r} != {cert.not_valid_after_utc!r}"
    )

    _poll_listed(ctx, iot, cert_id, present=True)

    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    status = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]["status"]
    assert status == "INACTIVE", f"status after deactivating: {status!r}"
    iot.delete_certificate(certificateId=cert_id)

    code, message = _refusal(lambda: iot.describe_certificate(certificateId=cert_id))
    masked = message.replace(cert_id, "<id>")
    assert code == "ResourceNotFoundException", f"DescribeCertificate after delete: {code!r}"
    assert message.startswith("CertificateId ") and message.endswith(" does not exist"), (
        f"DescribeCertificate after delete: {masked!r}"
    )
    code, message = _refusal(
        lambda: iot.update_certificate(certificateId=cert_id, newStatus="ACTIVE")
    )
    masked = message.replace(cert_id, "<id>")
    assert code == "ResourceNotFoundException", f"UpdateCertificate after delete: {code!r}"
    assert message.startswith("CertificateId ") and message.endswith(" does not exist"), (
        f"UpdateCertificate after delete: {masked!r}"
    )
    _poll_listed(ctx, iot, cert_id, present=False)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
