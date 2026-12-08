"""export-certificate-private-ca-passphrase-length-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography import x509

from behavioral_harness import tags

CHECK = "export-certificate-private-ca-passphrase-length-rejected"
GROUP = "export"
SERVICES = ["acm", "acm-pca"]

_ROOT_CA_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_SHORT_PASSPHRASE = b"Ab1"
_LONG_PASSPHRASE = b"Ab12"
_X = (
    "ValidationException",
    "1 validation error detected: Value at 'passphrase' failed to satisfy constraint: "
    "Member must have length greater than or equal to 4",
)


def expect_error(fn, code, message):
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        got = (err.get("Code"), err.get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(
        f"expected the call to be rejected with {(code, message)!r}, but it succeeded: {result!r}"
    )


def _wait_until(poll, is_done, *, budget_s: float, step_s: float = 2.0, what: str):
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        seen = poll()
        if is_done(seen):
            return seen
        time.sleep(step_s)
    raise AssertionError(f"timed out after {budget_s}s waiting for {what}; last seen {seen!r}")


def _ca_status(pca, ca_arn) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)["CertificateAuthority"]["Status"]


def _retire_ca(ctx, pca, ca_arn) -> None:
    """Disable an ACTIVE CA, then delete it (a PENDING_CERTIFICATE CA directly) with the minimum
    retention window, waiting for DELETED."""
    deadline = time.monotonic() + 420.0
    while time.monotonic() < deadline:
        try:
            status = _ca_status(pca, ca_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if status == "ACTIVE":
            try:
                pca.update_certificate_authority(CertificateAuthorityArn=ca_arn, Status="DISABLED")
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ConcurrentModificationException":
                    raise
            time.sleep(2)
            continue
        if status == "CREATING":
            time.sleep(2)
            continue
        try:
            pca.delete_certificate_authority(CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code in ("InvalidStateException", "ConcurrentModificationException"):
                time.sleep(3)
                continue
            raise
        time.sleep(2)
    raise AssertionError(f"certificate authority {ca_arn!r} never reached DELETED within 420s")


def _stand_up_root_ca(ctx) -> str:
    """Create a ROOT, GENERAL_PURPOSE private CA and self-activate it so it can issue certificates."""
    pca = ctx.client("acm-pca")
    common_name = ctx.unique_name("sim2real-behav-pphrca").rstrip("-")
    created = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": common_name},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="GENERAL_PURPOSE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ca_arn = created["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda: _retire_ca(ctx, pca, ca_arn))

    _wait_until(
        lambda: _ca_status(pca, ca_arn), lambda s: s == "PENDING_CERTIFICATE",
        budget_s=180.0, what="the CA reaching PENDING_CERTIFICATE",
    )

    def _csr_or_none():
        try:
            return pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn).get("Csr")
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("RequestInProgressException", "InvalidStateException"):
                return None
            raise

    csr_pem = _wait_until(_csr_or_none, bool, budget_s=180.0, what="the CA's CSR becoming available")

    self_signed_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=csr_pem.encode("ascii"),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_CA_TEMPLATE,
        Validity={"Value": 3, "Type": "YEARS"},
    )["CertificateArn"]

    def _signed_root_or_none():
        try:
            return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=self_signed_arn).get(
                "Certificate"
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return None
            raise

    signed_root_pem = _wait_until(
        _signed_root_or_none, bool, budget_s=180.0, what="the signed root certificate becoming readable"
    )
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=signed_root_pem.encode("ascii")
    )
    _wait_until(
        lambda: _ca_status(pca, ca_arn), lambda s: s == "ACTIVE",
        budget_s=180.0, what="the CA reaching ACTIVE after importing its own root certificate",
    )
    return ca_arn


def _exported_public_key_bytes(acm, cert_arn, passphrase: bytes) -> bytes:
    """Export cert_arn, decrypt the private key with passphrase and return its public key, DER-encoded."""
    exported = acm.export_certificate(CertificateArn=cert_arn, Passphrase=passphrase)
    key_pem = exported["PrivateKey"]
    if isinstance(key_pem, str):
        key_pem = key_pem.encode("ascii")
    private_key = serialization.load_pem_private_key(key_pem, password=passphrase)

    cert_pem = exported["Certificate"]
    if isinstance(cert_pem, str):
        cert_pem = cert_pem.encode("ascii")
    cert = x509.load_pem_x509_certificate(cert_pem)

    key_spki = private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    cert_spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    assert key_spki == cert_spki, (
        "the private key ExportCertificate returned does not belong to the exported certificate"
    )
    return key_spki


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExportCertificate on a private-CA-issued certificate rejects a 3-byte Passphrase with
    ValidationException, while the identical call with a 4-byte Passphrase succeeds and the
    returned private key decrypts under it to the certificate's own key."""
    acm = ctx.client("acm")
    ca_arn = _stand_up_root_ca(ctx)

    domain = f"{ctx.unique_name('sim2real-behav-pphrase').lower()}.example.com"
    cert_arn = acm.request_certificate(
        DomainName=domain,
        ValidationMethod="DNS",
        CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda: acm.delete_certificate(CertificateArn=cert_arn))

    issued = _wait_until(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c["Status"] == "ISSUED",
        budget_s=240.0, what="the certificate reaching ISSUED",
    )
    assert issued["Type"] == "PRIVATE", f"expected Type 'PRIVATE', got {issued['Type']!r}"

    control_key = _exported_public_key_bytes(acm, cert_arn, _LONG_PASSPHRASE)

    expect_error(lambda: acm.export_certificate(CertificateArn=cert_arn, Passphrase=_SHORT_PASSPHRASE), *_X)

    repeat_key = _exported_public_key_bytes(acm, cert_arn, _LONG_PASSPHRASE)
    assert repeat_key == control_key, (
        "the same ExportCertificate call returned a different key after the rejected short-passphrase "
        "attempt -- the exported key must be stable across calls"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
