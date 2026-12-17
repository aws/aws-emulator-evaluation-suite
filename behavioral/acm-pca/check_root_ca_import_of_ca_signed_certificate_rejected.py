"""root-ca-import-of-ca-signed-certificate-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from behavioral_harness import tags

CHECK = "root-ca-import-of-ca-signed-certificate-rejected"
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


def _der(pem):
    return x509.load_pem_x509_certificate(pem.encode()).public_bytes(Encoding.DER)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ROOT CA refuses a certificate another CA signed for its own CSR and stays pending; the
    same CA then activates with its CSR self-signed, and serves that certificate with no chain.

    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_ImportCertificateAuthorityCertificate.html
    """
    pca = ctx.client("acm-pca")

    issuer = _new_root(ctx, pca, "issuer")
    issuer_pem = _sign(pca, issuer, _csr_of(pca, issuer), _SELF_SIGNED_TEMPLATE, 365)
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=issuer, Certificate=issuer_pem.encode())
    _until(lambda: _state(pca, issuer), lambda s: s == "ACTIVE", "issuer ACTIVE")

    target = _new_root(ctx, pca, "target")
    target_csr = _csr_of(pca, target)
    foreign_pem = _sign(pca, issuer, target_csr, _INTERMEDIATE_TEMPLATE, 5)
    foreign = x509.load_pem_x509_certificate(foreign_pem.encode())
    assert foreign.issuer != foreign.subject, (
        f"the certificate signed by the other CA should not be self-issued: issuer {foreign.issuer!r}"
    )

    got = _refusal(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=target, Certificate=foreign_pem.encode(), CertificateChain=issuer_pem.encode(),
    ))
    assert got == (
        "InvalidRequestException",
        "The CA certificate is not self-signed and hence can not be imported for a CA with type Root.",
    ), f"importing a CA-signed certificate into a ROOT CA returned {got!r}"

    assert _state(pca, target) == "PENDING_CERTIFICATE", (
        f"the refused import changed the ROOT CA's status to {_state(pca, target)!r}"
    )
    unread = _refusal(lambda: pca.get_certificate_authority_certificate(CertificateAuthorityArn=target))
    assert unread == (
        "InvalidStateException",
        f"The certificate authority {target} is not in the correct state to have a certificate signing request.",
    ), f"reading the certificate of the CA whose import was refused returned {unread!r}"

    own_pem = _sign(pca, target, target_csr, _SELF_SIGNED_TEMPLATE, 365)
    own = x509.load_pem_x509_certificate(own_pem.encode())
    assert own.issuer == own.subject, f"the CA's own certificate is not self-issued: {own.issuer!r}"
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=target, Certificate=own_pem.encode())
    _until(lambda: _state(pca, target), lambda s: s == "ACTIVE", "target ACTIVE")

    served = pca.get_certificate_authority_certificate(CertificateAuthorityArn=target)
    assert _der(served["Certificate"]) == own.public_bytes(Encoding.DER), (
        f"the activated ROOT CA serves a certificate other than its self-signed one: {served['Certificate'][:80]!r}"
    )
    assert not served.get("CertificateChain"), (
        f"a ROOT CA's certificate came back with a chain: {served.get('CertificateChain')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
