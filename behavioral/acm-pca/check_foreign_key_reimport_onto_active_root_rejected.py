"""foreign-key-reimport-onto-active-root-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "foreign-key-reimport-onto-active-root-rejected"
GROUP = "validation"
SERVICES = ["acm-pca"]

_SELF_TPL = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_SIGNING = "SHA256WITHRSA"
_FIRST_DAYS = 400
_RENEWED_DAYS = 800


def _wait_budget(ctx, floor_s: float = 60.0, reserve_s: float = 60.0) -> float:
    """Seconds one wait may take: what the runner leaves the body, less a cleanup reserve."""
    left = ctx.time_left()
    if left is None:
        return 300.0
    return max(floor_s, left - reserve_s)


def _until(read, ok, budget_s: float, what: str):
    """Re-read until ok(value) holds, backing off to 2 s; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an acceptance raises instead."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the import was accepted although it should be refused: {accepted!r}")


def _describe(pca, arn: str) -> dict:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]


def _dispose(ctx, pca, arn: str) -> None:
    """Disable an ACTIVE CA, delete it with the shortest restore window, and wait for DELETED."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 120.0) - 5.0)
    for attempt in range(1, 11):
        try:
            status = _describe(pca, arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            break
        try:
            if status == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            elif status != "CREATING":
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7
                )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "ConcurrentModificationException", "InvalidStateException"
            ):
                raise
        time.sleep(min(2.0 * attempt, 8.0))
    raise AssertionError(f"the root CA did not reach DELETED; last status {status!r}")


def _signed(ctx, pca, arn: str, csr: str, days: int) -> str:
    """A root certificate the CA signs for its own CSR, once it is readable."""
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr.encode(), SigningAlgorithm=_SIGNING,
        TemplateArn=_SELF_TPL, Validity={"Value": days, "Type": "DAYS"},
    )["CertificateArn"]
    assert re.fullmatch(re.escape(arn) + r"/certificate/[0-9a-f]{32}", cert_arn), (
        f"IssueCertificate answered a certificate ARN of unexpected shape: {cert_arn!r}"
    )

    def read():
        try:
            return pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=cert_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return {}
            raise

    return _until(read, lambda r: bool(r.get("Certificate")), _wait_budget(ctx),
                  "the issued root certificate")["Certificate"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ACTIVE root CA refuses a reimported self-signed certificate for another key pair with
    CertificateMismatchException and keeps its certificate and NotAfter; one reissued for its own
    key then imports.
    """
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
    except ImportError as exc:
        raise RequiredToolMissing(["cryptography"]) from exc

    pca = ctx.client("acm-pca")
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": _SIGNING,
            "Subject": {"CommonName": ctx.unique_name("sim2real-mismatch-ca-")},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _dispose(ctx, pca, a))
    arn_shape = rf"arn:aws[a-z-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    assert re.fullmatch(arn_shape, arn), f"CreateCertificateAuthority returned ARN {arn!r}"

    _until(lambda: _describe(pca, arn)["Status"], lambda s: s == "PENDING_CERTIFICATE",
           _wait_budget(ctx), "the CA reaching PENDING_CERTIFICATE")

    def read_csr():
        try:
            return pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return ""
            raise

    csr_pem = _until(read_csr, bool, _wait_budget(ctx), "the CA's CSR")
    own_pem = _signed(ctx, pca, arn, csr_pem, _FIRST_DAYS)
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=own_pem.encode()
    )
    active = _until(lambda: _describe(pca, arn), lambda c: c["Status"] == "ACTIVE",
                    _wait_budget(ctx), "the CA reaching ACTIVE")
    own = x509.load_pem_x509_certificate(own_pem.encode())
    assert active["NotAfter"].replace(microsecond=0) == own.not_valid_after_utc, (
        f"the ACTIVE CA reports NotAfter {active['NotAfter']!r}, expected {own.not_valid_after_utc!r}"
    )

    # Same subject and CA extensions as the CA's own CSR; only the key pair differs.
    subject = x509.load_pem_x509_csr(csr_pem.encode()).subject
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    foreign_pem = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(other_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=_RENEWED_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                          crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True,
        )
        .sign(other_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )

    got = _refusal(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=foreign_pem.encode()
    ))
    assert got == (
        "CertificateMismatchException",
        "The certificate subject public key info field contains a different public key "
        "or key algorithm than the CA certificate signing request.",
    ), f"reimporting a certificate for another key pair was refused as {got!r}"

    kept = _describe(pca, arn)
    assert kept["Status"] == "ACTIVE", f"the refused import moved the CA to {kept['Status']!r}"
    assert kept["NotAfter"].replace(microsecond=0) == own.not_valid_after_utc, (
        f"the refused import changed NotAfter to {kept['NotAfter']!r}"
    )
    served = pca.get_certificate_authority_certificate(CertificateAuthorityArn=arn)["Certificate"]
    assert served.strip() == own_pem.strip(), "the refused import replaced the served CA certificate"

    renewed_pem = _signed(ctx, pca, arn, csr_pem, _RENEWED_DAYS)
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=renewed_pem.encode()
    )
    renewed = x509.load_pem_x509_certificate(renewed_pem.encode())
    moved = _until(
        lambda: _describe(pca, arn),
        lambda c: c["NotAfter"].replace(microsecond=0) == renewed.not_valid_after_utc,
        _wait_budget(ctx), "NotAfter moving to the reissued certificate's expiry",
    )
    assert moved["Status"] == "ACTIVE", f"the CA left ACTIVE after the matching import: {moved['Status']!r}"
    now_served = pca.get_certificate_authority_certificate(CertificateAuthorityArn=arn)["Certificate"]
    assert now_served.strip() == renewed_pem.strip(), (
        "after the matching import the CA does not serve the reissued certificate"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
