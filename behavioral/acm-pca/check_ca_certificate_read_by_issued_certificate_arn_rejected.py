"""ca-certificate-read-by-issued-certificate-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import Encoding

from behavioral_harness import tags

CHECK = "ca-certificate-read-by-issued-certificate-arn-rejected"
GROUP = "arn-forms"
SERVICES = ["acm-pca"]

_SELF_SIGNED_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_LEAF_TEMPLATE = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"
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


def _new_root(ctx, pca, label):
    """A pending ROOT CA in short-lived mode, tagged, with its removal registered."""
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": _SIGNING,
            "Subject": {"CommonName": ctx.unique_name(f"pca-{label}")[:64]},
        },
        CertificateAuthorityType="ROOT",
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
    """Issue ``csr`` from ``issuer``; return its ARN and signed PEM once it is retrievable."""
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

    return cert_arn, _until(read, bool, "the issued certificate")


def _leaf_csr(common_name):
    """A PEM CSR for a fresh P-256 key, for an end-entity certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    return x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256()).public_bytes(
        Encoding.PEM
    ).decode()


def _der(pem):
    return x509.load_pem_x509_certificate(pem.encode()).public_bytes(Encoding.DER)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetCertificateAuthorityCertificate answers not-found for the ARN of a certificate the CA
    issued, though that ARN extends the CA's own; GetCertificate still serves the certificate by it.

    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_GetCertificateAuthorityCertificate.html
    """
    pca = ctx.client("acm-pca")

    ca = _new_root(ctx, pca, "issuer")
    _, ca_pem = _sign(pca, ca, _csr_of(pca, ca), _SELF_SIGNED_TEMPLATE, 365)
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=ca, Certificate=ca_pem.encode())
    _until(lambda: _state(pca, ca), lambda s: s == "ACTIVE", "CA ACTIVE")

    served = pca.get_certificate_authority_certificate(CertificateAuthorityArn=ca)
    assert _der(served["Certificate"]) == _der(ca_pem), (
        f"the CA's own ARN served another certificate: {served['Certificate'][:80]!r}"
    )

    leaf_arn, leaf_pem = _sign(pca, ca, _leaf_csr(ctx.unique_name("pca-leaf")[:64]), _LEAF_TEMPLATE, 2)
    assert re.fullmatch(rf"{re.escape(ca)}/certificate/[0-9a-f]{{32}}", leaf_arn), (
        f"the issued certificate's ARN is not the CA's ARN plus /certificate/<32 hex>: {len(leaf_arn)} chars"
    )

    got = _refusal(lambda: pca.get_certificate_authority_certificate(CertificateAuthorityArn=leaf_arn))
    assert got == ("ResourceNotFoundException", "Could not find specified CA"), (
        f"reading a CA certificate by an issued certificate's ARN returned {got!r}"
    )

    by_leaf = pca.get_certificate(CertificateAuthorityArn=ca, CertificateArn=leaf_arn)
    leaf = x509.load_pem_x509_certificate(by_leaf["Certificate"].encode())
    assert _der(by_leaf["Certificate"]) == _der(leaf_pem), "GetCertificate served a different leaf"
    leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(ca_pem.encode()))
    ca_view = x509.load_pem_x509_certificate(served["Certificate"].encode())
    assert leaf.subject != ca_view.subject, (
        f"the leaf and the CA share the subject {leaf.subject.rfc4514_string()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
