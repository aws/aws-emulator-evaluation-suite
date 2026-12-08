"""private-ca-certificate-renewal-eligible-after-export."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "private-ca-certificate-renewal-eligible-after-export"
GROUP = "data-plane"
SERVICES = ["acm", "acm-pca"]

_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_DELETION_DAYS = 7


def _poll(probe, predicate, *, timeout_s, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(value) holds; raise naming the last value on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not reached within {timeout_s}s; last observed {last!r}")


def _refused(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _describe_ca(pca, ca_arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)["CertificateAuthority"]


def _teardown_ca(pca, ca_arn):
    """Disable an ACTIVE CA, delete it from any deletable state, and poll until it is DELETED or gone."""

    def _undo():
        deadline = time.monotonic() + 300.0
        status = None
        while time.monotonic() < deadline:
            try:
                status = _describe_ca(pca, ca_arn).get("Status")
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
            if status in ("DISABLED", "FAILED", "CREATING", "PENDING_CERTIFICATE", "EXPIRED"):
                try:
                    pca.delete_certificate_authority(
                        CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=_DELETION_DAYS
                    )
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code in ("InvalidStateException", "ConcurrentModificationException"):
                        time.sleep(2)
                        continue
                    if code == "ResourceNotFoundException":
                        return
                    raise
            time.sleep(2)
        raise AssertionError(
            f"certificate authority never reached Status=DELETED within 300s, last observed {status!r}"
        )

    return _undo


def _create_active_root_ca(ctx):
    """Create a GENERAL_PURPOSE ROOT private CA, self-sign it to ACTIVE, and grant ACM the
    IssueCertificate/GetCertificate/ListPermissions permissions a forced renewal needs."""
    pca = ctx.client("acm-pca")
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-xsvc-renew-").rstrip("-")},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="GENERAL_PURPOSE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown_ca(pca, ca_arn))

    _poll(
        lambda: _describe_ca(pca, ca_arn), lambda c: c.get("Status") == "PENDING_CERTIFICATE",
        timeout_s=180, description="CA reaching PENDING_CERTIFICATE",
    )
    csr_pem = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn)["Csr"]
    root_cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=csr_pem.encode("ascii"),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TEMPLATE,
        Validity={"Value": 3, "Type": "YEARS"},
    )["CertificateArn"]

    def _fetch_root():
        try:
            return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=root_cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return None
            raise

    signed = _poll(
        _fetch_root, lambda v: bool(v and v.get("Certificate")), timeout_s=180,
        description="GetCertificate returning the self-signed root",
    )
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=signed["Certificate"].encode("ascii")
    )
    _poll(
        lambda: _describe_ca(pca, ca_arn), lambda c: c.get("Status") == "ACTIVE", timeout_s=180,
        description="CA reaching ACTIVE after self-activation",
    )

    pca.create_permission(
        CertificateAuthorityArn=ca_arn,
        Principal="acm.amazonaws.com",
        Actions=["IssueCertificate", "GetCertificate", "ListPermissions"],
    )
    ctx.on_cleanup(
        lambda: pca.delete_permission(CertificateAuthorityArn=ca_arn, Principal="acm.amazonaws.com")
    )
    return ca_arn


def _self_signed_cert(common_name):
    """A fresh self-signed cert/key pair for ImportCertificate. Returns (cert_pem, key_pem)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A certificate issued by an ACTIVE root private CA reaches RenewalEligibility ELIGIBLE once
    exported, and a forced RenewCertificate then reissues it with Type and Status unchanged; the
    identical call stays refused on an imported certificate, which export cannot make eligible.
    """
    acm = ctx.client("acm")

    ca_arn = _create_active_root_ca(ctx)

    domain = f"{ctx.unique_name('sim2real-xsvc-renew-').lower()}.example.com"
    cert_arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda: acm.delete_certificate(CertificateArn=cert_arn))

    issued = _poll(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c.get("Status") == "ISSUED", timeout_s=240,
        description="certificate reaching ISSUED",
    )
    assert issued["Type"] == "PRIVATE", f"expected Type PRIVATE, got {issued['Type']!r}"
    serial_before = issued["Serial"]

    acm.export_certificate(CertificateArn=cert_arn, Passphrase=b"sim2real-renew-pass-7421")

    eligible = _poll(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c.get("RenewalEligibility") == "ELIGIBLE", timeout_s=120,
        description="RenewalEligibility reaching ELIGIBLE after export",
    )
    assert eligible["Type"] == "PRIVATE", f"expected Type still PRIVATE, got {eligible['Type']!r}"

    acm.renew_certificate(CertificateArn=cert_arn)

    renewed = _poll(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c.get("RenewalSummary", {}).get("RenewalStatus") in ("SUCCESS", "FAILED"),
        timeout_s=240, description="RenewalSummary.RenewalStatus reaching a terminal value",
    )
    renewal_status = renewed["RenewalSummary"]["RenewalStatus"]
    assert renewal_status == "SUCCESS", (
        f"expected the forced renewal to succeed on a CA that authorized ACM to reissue, got "
        f"{renewal_status!r} (reason {renewed['RenewalSummary'].get('RenewalStatusReason')!r})"
    )
    assert renewed["Type"] == "PRIVATE", f"expected Type still PRIVATE after renewal, got {renewed['Type']!r}"
    assert renewed["Status"] == "ISSUED", f"expected Status still ISSUED after renewal, got {renewed['Status']!r}"
    assert renewed["Serial"] != serial_before, (
        f"expected a new Serial from the reissuance, kept the pre-renewal value {serial_before!r}"
    )

    # Positive control from the opposite class: the export step that made the private-CA
    # certificate eligible does nothing for an imported one, which stays refused.
    import_domain = f"{ctx.unique_name('sim2real-xsvc-renew-imp-').lower()}.example.com"
    cert_pem, key_pem = _self_signed_cert(import_domain)
    imported_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]
    ctx.on_cleanup(lambda: acm.delete_certificate(CertificateArn=imported_arn))

    before_import = acm.describe_certificate(CertificateArn=imported_arn)["Certificate"]
    assert before_import["RenewalEligibility"] == "INELIGIBLE", (
        f"expected an imported certificate to report RenewalEligibility INELIGIBLE, got "
        f"{before_import['RenewalEligibility']!r}"
    )

    code, message = _refused(lambda: acm.renew_certificate(CertificateArn=imported_arn))
    assert code == "ValidationException", f"expected ValidationException, got {code!r}: {message!r}"
    expected_message = (
        f"Certificate ARN {imported_arn} is for a public or imported certificate "
        "and not eligible for the Renew Certificate API"
    )
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    still = acm.describe_certificate(CertificateArn=imported_arn)["Certificate"]
    assert still["Status"] == "ISSUED", f"a rejected renewal must not move Status, got {still['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
