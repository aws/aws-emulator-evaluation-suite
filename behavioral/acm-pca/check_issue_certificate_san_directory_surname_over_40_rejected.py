"""issue-certificate-san-directory-surname-over-40-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "issue-certificate-san-directory-surname-over-40-rejected"
GROUP = "validation"
SERVICES = ["acm-pca"]

_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_PASSTHROUGH_TEMPLATE = "arn:aws:acm-pca:::template/EndEntityCertificate_APIPassthrough/V1"
_SURNAME_AT_LIMIT = "Major" * 8


def _refusal(fn):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, but AWS accepted it: {answer!r}")


def _wait(probe, done, what, budget_s=240.0):
    """Re-read ``probe`` every 2 s until ``done`` holds; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _status(pca, arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"][
        "Status"]


def _when_ready(fn):
    """Call ``fn`` until AWS stops answering RequestInProgressException; return its answer."""
    def probe():
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException":
                raise
            return None
    return _wait(probe, lambda v: v is not None, "the in-progress read")


def _retire_ca(pca, arn):
    """Disable and delete the CA, then wait until it reads DELETED."""
    try:
        status = _status(pca, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "DELETED":
        return
    if status == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
        _wait(lambda: _status(pca, arn), lambda s: s == "DISABLED", "disabling the CA")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    _wait(lambda: _status(pca, arn), lambda s: s == "DELETED", "deleting the CA")


def _leaf_csr() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.example.com")])
    return x509.CertificateSigningRequestBuilder().subject_name(subject).sign(
        key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def _passthrough(surname):
    return {"Extensions": {"SubjectAlternativeNames": [
        {"DnsName": "leaf.example.com"},
        {"DirectoryName": {"CommonName": "Mary Major", "Surname": surname}},
    ]}}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """IssueCertificate under an API-passthrough template puts a 40-character SAN directory-name
    surname into the issued certificate, and refuses a 41-character one with a ValidationException.
    """
    pca = ctx.client("acm-pca")
    raw = ctx.client("acm-pca", config=Config(parameter_validation=False))

    created = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": "surname-bound.example.com", "Organization": "AnyCompany"},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ca_arn = created["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda: _retire_ca(pca, ca_arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ca_arn,
    ), f"CreateCertificateAuthority returned an ARN of an unexpected form: {ca_arn!r}"

    _wait(lambda: _status(pca, ca_arn), lambda s: s == "PENDING_CERTIFICATE",
          "the CA reaching PENDING_CERTIFICATE")
    csr = _when_ready(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn))
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr["Csr"], SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TEMPLATE, Validity={"Type": "DAYS", "Value": 30},
    )["CertificateArn"]
    assert re.fullmatch(re.escape(ca_arn) + r"/certificate/[0-9a-f]{32}", root_arn), (
        f"IssueCertificate returned a root certificate ARN of an unexpected form: {root_arn!r}")
    root = _when_ready(lambda: pca.get_certificate(
        CertificateAuthorityArn=ca_arn, CertificateArn=root_arn))
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=root["Certificate"])
    _wait(lambda: _status(pca, ca_arn), lambda s: s == "ACTIVE", "the CA becoming ACTIVE")

    leaf_csr = _leaf_csr()
    assert len(_SURNAME_AT_LIMIT) == 40, len(_SURNAME_AT_LIMIT)
    leaf_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=leaf_csr, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_PASSTHROUGH_TEMPLATE, Validity={"Type": "DAYS", "Value": 1},
        ApiPassthrough=_passthrough(_SURNAME_AT_LIMIT),
    )["CertificateArn"]
    assert re.fullmatch(re.escape(ca_arn) + r"/certificate/[0-9a-f]{32}", leaf_arn), (
        f"IssueCertificate returned a leaf certificate ARN of an unexpected form: {leaf_arn!r}")
    leaf_pem = _when_ready(lambda: pca.get_certificate(
        CertificateAuthorityArn=ca_arn, CertificateArn=leaf_arn))["Certificate"]

    leaf = x509.load_pem_x509_certificate(leaf_pem.encode())
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["leaf.example.com"], (
        f"the DNS SAN was not carried into the certificate: {san!r}")
    dir_names = san.get_values_for_type(x509.DirectoryName)
    assert len(dir_names) == 1, f"expected one directory-name SAN, got {dir_names!r}"
    surnames = [a.value for a in dir_names[0].get_attributes_for_oid(NameOID.SURNAME)]
    assert surnames == [_SURNAME_AT_LIMIT], (
        f"the directory-name SAN must carry the 40-character surname; it carries {surnames!r}")
    cns = [a.value for a in dir_names[0].get_attributes_for_oid(NameOID.COMMON_NAME)]
    assert cns == ["Mary Major"], f"the directory-name SAN common name was {cns!r}"

    over = _SURNAME_AT_LIMIT + "s"
    got = _refusal(lambda: raw.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=leaf_csr, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_PASSTHROUGH_TEMPLATE, Validity={"Type": "DAYS", "Value": 1},
        ApiPassthrough=_passthrough(over),
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at "
        "'apiPassthrough.extensions.subjectAlternativeNames.2.member.directoryName.surname' "
        "failed to satisfy constraint: Member must have length less than or equal to 40",
    ), f"a 41-character surname must be refused at its length bound; got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
