"""ocsp-custom-cname-with-a-protocol-prefix-rejected."""
from __future__ import annotations

import re
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ocsp-custom-cname-with-a-protocol-prefix-rejected"
GROUP = "revocation"
SERVICES = ["acm-pca"]

_ROOT = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_TLS_LEAF = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"
_SIGNING = "SHA256WITHRSA"
_MIN_RETENTION_DAYS = 7
# The whole teardown fits inside the runner's cleanup budget.
_TEARDOWN_S = 45.0


def _left(ctx, cap):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 60.0))


def _until(read, done, *, budget_s, what):
    """Read until done(value) holds; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _in_progress_as_none(call):
    """call(), or None while the service still answers RequestInProgressException."""
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RequestInProgressException":
            return None
        raise


def _status(pca, arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["Status"]


def _retire(pca, arn):
    """Disable the CA when ACTIVE, delete it at the 7-day minimum and wait for DELETED."""
    end = time.monotonic() + _TEARDOWN_S

    def rest():
        return max(1.0, end - time.monotonic())

    try:
        status = _until(lambda: _status(pca, arn), lambda s: s != "CREATING",
                        budget_s=rest(), what="CA out of CREATING")
        if status == "ACTIVE":
            pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            status = _until(lambda: _status(pca, arn), lambda s: s == "DISABLED",
                            budget_s=rest(), what="CA DISABLED")
        if status != "DELETED":
            pca.delete_certificate_authority(
                CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=_MIN_RETENTION_DAYS)
        _until(lambda: _status(pca, arn), lambda s: s == "DELETED",
               budget_s=rest(), what="CA DELETED")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _fetch(pca, ca_arn, cert_arn, budget_s):
    from cryptography import x509

    pem = _until(
        lambda: _in_progress_as_none(lambda: pca.get_certificate(
            CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)["Certificate"]),
        bool, budget_s=budget_s, what="issued certificate readable")
    return x509.load_pem_x509_certificate(pem.encode("ascii"))


def _certificate_arn(ca_arn, cert_arn):
    """Assert cert_arn is the issuing CA's ARN, then /certificate/ and 32 hex digits."""
    assert re.fullmatch(re.escape(ca_arn) + r"/certificate/[0-9a-f]{32}", cert_arn), (
        f"IssueCertificate returned {cert_arn!r}, not a certificate ARN under the issuing CA")


def _activate(ctx, pca, ca_arn):
    """Sign the CA's own CSR with the root template and install it; return the CA certificate."""
    _until(lambda: _status(pca, ca_arn), lambda s: s == "PENDING_CERTIFICATE",
           budget_s=_left(ctx, 180), what="CA PENDING_CERTIFICATE")
    csr = _until(
        lambda: _in_progress_as_none(lambda: pca.get_certificate_authority_csr(
            CertificateAuthorityArn=ca_arn)["Csr"]),
        bool, budget_s=_left(ctx, 180), what="CA CSR readable")
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr.encode("ascii"), SigningAlgorithm=_SIGNING,
        TemplateArn=_ROOT, Validity={"Value": 2, "Type": "YEARS"})["CertificateArn"]
    _certificate_arn(ca_arn, root_arn)
    ca_cert = _fetch(pca, ca_arn, root_arn, _left(ctx, 180))
    from cryptography.hazmat.primitives import serialization

    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn,
        Certificate=ca_cert.public_bytes(serialization.Encoding.PEM))
    _until(lambda: _status(pca, ca_arn), lambda s: s == "ACTIVE",
           budget_s=_left(ctx, 180), what="CA ACTIVE")
    return ca_cert


def _csr(common_name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    req = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return req.public_bytes(serialization.Encoding.PEM)


def _responders(cert):
    """The OCSP responder URIs in the certificate's authority information access, or []."""
    from cryptography import x509
    from cryptography.x509.oid import AuthorityInformationAccessOID

    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound:
        return []
    return [d.access_location.value for d in aia
            if d.access_method == AuthorityInformationAccessOID.OCSP]


def _ocsp(pca, arn):
    ca = pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]
    return ca.get("RevocationConfiguration", {}).get("OcspConfiguration")


def _issue_leaf(ctx, pca, ca_arn, common_name):
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=_csr(common_name), SigningAlgorithm=_SIGNING,
        TemplateArn=_TLS_LEAF, Validity={"Value": 1, "Type": "DAYS"})["CertificateArn"]
    _certificate_arn(ca_arn, cert_arn)
    return _fetch(pca, ca_arn, cert_arn, _left(ctx, 180))


def _create_ca(ctx, pca, ocsp):
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048", "SigningAlgorithm": _SIGNING,
            "Subject": {"CommonName": ctx.unique_name("sim2real-ocsp-ca-")[:64]},
        },
        RevocationConfiguration={"OcspConfiguration": ocsp},
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    return ca_arn


def _refusal(call):
    """(code, message) of the ClientError call() raises; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, it succeeded: {result!r}")


def _host_of_responder(cert):
    uris = _responders(cert)
    assert len(uris) == 1, f"the issued certificate names OCSP responders {uris!r}, expected one"
    return urlsplit(uris[0]).hostname


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateCertificateAuthority refuses an OcspCustomCname carrying an https:// prefix with
    ValidationException and keeps the CNAME in force; the bare host name is accepted and issued.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/ocsp-customize.html
    """
    pca = ctx.client("acm-pca")
    first = ctx.unique_name("ocsp-a-").lower() + ".example.com"
    second = ctx.unique_name("ocsp-b-").lower() + ".example.com"
    ca_arn = _create_ca(ctx, pca, {"Enabled": True, "OcspCustomCname": first})
    ctx.on_cleanup(lambda a=ca_arn: _retire(pca, a))
    ca_form = rf"arn:[^:]+:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    assert re.fullmatch(ca_form, ca_arn), f"CreateCertificateAuthority returned {ca_arn!r}"
    ca_cert = _activate(ctx, pca, ca_arn)

    before = _issue_leaf(ctx, pca, ca_arn, "before.example.com")
    assert _host_of_responder(before) == first, "the CA does not name its configured CNAME"

    prefixed = "https://" + second
    got = _refusal(lambda: pca.update_certificate_authority(
        CertificateAuthorityArn=ca_arn,
        RevocationConfiguration={"OcspConfiguration": {"Enabled": True,
                                                       "OcspCustomCname": prefixed}}))
    assert got == ("ValidationException", (
        "The OCSP custom CNAME was invalid. Please do not include a protocol "
        '(e.g. "http://") in the CNAME.')), f"the prefixed CNAME got {got!r}"

    assert _ocsp(pca, ca_arn) == {"Enabled": True, "OcspCustomCname": first}, (
        f"the refused update changed OcspConfiguration to {_ocsp(pca, ca_arn)!r}")
    held = _issue_leaf(ctx, pca, ca_arn, "held.example.com")
    assert _host_of_responder(held) == first, "after the refusal the CA names another responder"

    pca.update_certificate_authority(
        CertificateAuthorityArn=ca_arn,
        RevocationConfiguration={"OcspConfiguration": {"Enabled": True,
                                                       "OcspCustomCname": second}})
    _until(lambda: _ocsp(pca, ca_arn),
           lambda c: c == {"Enabled": True, "OcspCustomCname": second},
           budget_s=_left(ctx, 120), what="the bare CNAME described")
    after = _issue_leaf(ctx, pca, ca_arn, "after.example.com")
    assert _host_of_responder(after) == second, "the accepted CNAME is not named by new certificates"
    after.verify_directly_issued_by(ca_cert)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
