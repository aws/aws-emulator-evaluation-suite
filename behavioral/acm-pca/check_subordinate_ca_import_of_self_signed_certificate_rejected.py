"""subordinate-ca-import-of-self-signed-certificate-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding

from behavioral_harness import tags

CHECK = "subordinate-ca-import-of-self-signed-certificate-rejected"
GROUP = "ca-activation"
SERVICES = ["acm-pca"]

_SELF_SIGNED_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_INTERMEDIATE_TEMPLATE = "arn:aws:acm-pca:::template/SubordinateCACertificate_PathLen0/V1"
_SIGNING = "SHA256WITHECDSA"


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises naming what came back."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _until(read, done, what, budget_s=300.0):
    """Read until ``done(value)``; raise with the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _state(pca, arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]


def _remove_ca(pca, arn):
    """Disable an active CA, delete it with the shortest restore window, and wait for DELETED."""
    try:
        state = _until(lambda: _state(pca, arn), lambda s: s != "CREATING", "CA leaving CREATING")
        if state == "DELETED":
            return
        if state == "ACTIVE":
            pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            _until(lambda: _state(pca, arn), lambda s: s == "DISABLED", "CA DISABLED")
        pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
        _until(lambda: _state(pca, arn), lambda s: s == "DELETED", "CA DELETED")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _new_ca(ctx, pca, label, kind):
    """A pending CA of ``kind`` in short-lived mode, tagged, with its removal registered."""
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": _SIGNING,
            "Subject": {"CommonName": ctx.unique_name(f"pca-{label}")[:64]},
        },
        CertificateAuthorityType=kind,
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "check", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _remove_ca(pca, a))
    assert re.fullmatch(
        rf"arn:[a-z-]+:acm-pca:{re.escape(ctx.region)}:{re.escape(ctx.account)}:certificate-authority/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        arn,
    ), f"CreateCertificateAuthority returned a CA ARN of another shape ({len(arn)} chars)"
    _until(lambda: _state(pca, arn), lambda s: s == "PENDING_CERTIFICATE", "PENDING_CERTIFICATE")
    return arn


def _csr_of(pca, arn):
    def read():
        try:
            return pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return None
            raise

    return _until(read, bool, "the CA's CSR")


def _sign(pca, issuer, csr, template, days):
    """Issue ``csr`` from ``issuer`` and return the signed PEM once it is retrievable."""
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=issuer, Csr=csr.encode(), SigningAlgorithm=_SIGNING,
        TemplateArn=template, Validity={"Value": days, "Type": "DAYS"},
    )["CertificateArn"]

    def read():
        try:
            return pca.get_certificate(CertificateAuthorityArn=issuer, CertificateArn=cert_arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return None
            raise

    return _until(read, bool, "the issued certificate")


def _self_signed_ca_pem(name):
    """A locally made self-signed CA certificate for ``name``: basic constraints CA=true, critical."""
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=5))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(Encoding.PEM).decode()


def _der(pem):
    return x509.load_pem_x509_certificate(pem.encode()).public_bytes(Encoding.DER)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A SUBORDINATE CA refuses a self-signed CA certificate for its own subject, even with a valid
    chain, and stays pending; then it activates with its parent-signed certificate and serves it.
    The CA's private key stays in AWS, so the self-signed certificate carries a key of its own.
    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_ImportCertificateAuthorityCertificate.html
    """
    pca = ctx.client("acm-pca")

    parent = _new_ca(ctx, pca, "parent", "ROOT")
    parent_pem = _sign(pca, parent, _csr_of(pca, parent), _SELF_SIGNED_TEMPLATE, 365)
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=parent, Certificate=parent_pem.encode())
    _until(lambda: _state(pca, parent), lambda s: s == "ACTIVE", "parent ACTIVE")

    child = _new_ca(ctx, pca, "child", "SUBORDINATE")
    child_pem = _sign(pca, parent, _csr_of(pca, child), _INTERMEDIATE_TEMPLATE, 5)
    child_cert = x509.load_pem_x509_certificate(child_pem.encode())
    parent_cert = x509.load_pem_x509_certificate(parent_pem.encode())
    child_cert.verify_directly_issued_by(parent_cert)

    stray_pem = _self_signed_ca_pem(child_cert.subject)
    stray = x509.load_pem_x509_certificate(stray_pem.encode())
    assert stray.issuer == stray.subject == child_cert.subject, (
        f"the stray certificate is not self-issued for the child's subject: {stray.issuer.rfc4514_string()!r}"
    )

    got = _refusal(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=child, Certificate=stray_pem.encode(), CertificateChain=parent_pem.encode(),
    ))
    assert got == (
        "InvalidRequestException",
        "The CA certificate is self-signed and hence can not be imported for a CA with type Subordinate.",
    ), f"importing a self-signed certificate into a SUBORDINATE CA returned {got!r}"

    assert _state(pca, child) == "PENDING_CERTIFICATE", (
        f"the refused import changed the subordinate CA's status to {_state(pca, child)!r}"
    )
    unread = _refusal(lambda: pca.get_certificate_authority_certificate(CertificateAuthorityArn=child))
    assert unread == (
        "InvalidStateException",
        f"The certificate authority {child} is not in the correct state to have a certificate signing request.",
    ), f"reading the certificate of the CA whose import was refused returned {unread!r}"

    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=child, Certificate=child_pem.encode(), CertificateChain=parent_pem.encode(),
    )
    _until(lambda: _state(pca, child), lambda s: s == "ACTIVE", "child ACTIVE")

    served = pca.get_certificate_authority_certificate(CertificateAuthorityArn=child)
    assert _der(served["Certificate"]) == child_cert.public_bytes(Encoding.DER), (
        f"the activated subordinate serves another certificate: {served['Certificate'][:80]!r}"
    )
    assert _der(served["Certificate"]) != stray.public_bytes(Encoding.DER), (
        "the subordinate serves the self-signed certificate whose import was refused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
