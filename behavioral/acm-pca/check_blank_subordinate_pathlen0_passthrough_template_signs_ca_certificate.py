"""blank-subordinate-pathlen0-passthrough-template-signs-ca-certificate."""
from __future__ import annotations

import re
import time
from datetime import timedelta

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blank-subordinate-pathlen0-passthrough-template-signs-ca-certificate"
GROUP = "templates"
SERVICES = ["acm-pca"]

_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_SUB_TEMPLATE = (
    "arn:aws:acm-pca:::template/BlankSubordinateCACertificate_PathLen0_APIPassthrough/V1"
)
_DELETION_WINDOW_DAYS = 7  # the shortest PermanentDeletionTimeInDays the API accepts
_ROOT_DAYS = 30
_SUB_DAYS = 3  # a short-lived-mode authority signs certificates of at most seven days
_REQUESTED_CN = "requested-intermediate.example.com"
_PASSTHROUGH_CN = "passthrough-intermediate.example.com"
_PASSTHROUGH_ORG = "Example Intermediate Org"


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _authority_arn(ctx, arn: str) -> str:
    """``arn`` when it is a private CA ARN of this account and Region; raises otherwise."""
    pattern = (
        rf"arn:[^:]+:acm-pca:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":certificate-authority/{_UUID}"
    )
    assert re.fullmatch(pattern, arn), (
        f"the {len(arn)}-character CA ARN is not "
        "arn:<partition>:acm-pca:<region>:<account>:certificate-authority/<uuid>"
    )
    return arn


def _certificate_arn(ca_arn: str, arn: str) -> str:
    """``arn`` when it names a certificate under ``ca_arn``; raises otherwise."""
    assert re.fullmatch(re.escape(ca_arn) + r"/certificate/[0-9a-f]{32}", arn), (
        f"the {len(arn)}-character certificate ARN is not <CA ARN>/certificate/<32 hex>"
    )
    return arn


def _status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"
    ]["Status"]


def _decommission(pca, arn: str) -> None:
    """ACTIVE -> DISABLED -> deletion scheduled at the shortest window, until DELETED reads
    back; raises when the authority never reaches it."""
    last = None
    for _ in range(30):
        try:
            last = _status(pca, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if last == "DELETED":
            return
        try:
            if last == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            elif last != "CREATING":
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=arn,
                    PermanentDeletionTimeInDays=_DELETION_WINDOW_DAYS,
                )
        except ClientError as exc:
            # InvalidStateException while the previous status change settles
            if exc.response["Error"]["Code"] != "InvalidStateException":
                raise
        time.sleep(2)
    raise AssertionError(f"root authority never read DELETED; last status {last!r}")


def _wait_for(probe, what: str, ctx, cap_s: float = 240.0):
    """First truthy ``probe()``; raises naming ``what`` once the capped deadline passes."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(10.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {cap:.0f}s")
        time.sleep(2)


def _unless_in_progress(call):
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("RequestInProgressException", "InvalidStateException"):
            return None
        raise


def _fetch_cert(pca, ca_arn: str, cert_arn: str, ctx):
    return _wait_for(
        lambda: _unless_in_progress(
            lambda: pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)
        ),
        f"certificate {cert_arn.rsplit('/', 1)[-1]}", ctx,
    )["Certificate"]


@tags(
    "axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """BlankSubordinateCACertificate_PathLen0_APIPassthrough/V1 signs a CA certificate with
    critical CA TRUE pathlen 0 under the root, taking subject and key usage from ApiPassthrough.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/template-definitions.html
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.x509.oid import ExtensionOID, NameOID

    pca = ctx.client("acm-pca")
    root_cn = ctx.unique_name("sim2real-subpass-")[:64]
    root_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": root_cn},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=root_arn: _decommission(pca, a))
    _authority_arn(ctx, root_arn)

    _wait_for(lambda: _status(pca, root_arn) == "PENDING_CERTIFICATE",
              "root status PENDING_CERTIFICATE", ctx)
    root_csr = _wait_for(
        lambda: _unless_in_progress(
            lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=root_arn)["Csr"]
        ),
        "root CSR", ctx,
    )
    root_cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=root_arn, Csr=root_csr.encode(),
        SigningAlgorithm="SHA256WITHRSA", TemplateArn=_ROOT_TEMPLATE,
        Validity={"Value": _ROOT_DAYS, "Type": "DAYS"},
    )["CertificateArn"]
    _certificate_arn(root_arn, root_cert_arn)
    root_pem = _fetch_cert(pca, root_arn, root_cert_arn, ctx)
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=root_arn, Certificate=root_pem.encode()
    )
    _wait_for(lambda: _status(pca, root_arn) == "ACTIVE", "root status ACTIVE", ctx)
    root = x509.load_pem_x509_certificate(root_pem.encode())

    sub_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sub_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _REQUESTED_CN)]))
        .sign(sub_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    sub_arn = pca.issue_certificate(
        CertificateAuthorityArn=root_arn,
        Csr=sub_csr,
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_SUB_TEMPLATE,
        Validity={"Value": _SUB_DAYS, "Type": "DAYS"},
        ApiPassthrough={
            "Subject": {"CommonName": _PASSTHROUGH_CN, "Organization": _PASSTHROUGH_ORG},
            "Extensions": {"KeyUsage": {"KeyCertSign": True, "CRLSign": True}},
        },
    )["CertificateArn"]
    _certificate_arn(root_arn, sub_arn)
    sub = x509.load_pem_x509_certificate(_fetch_cert(pca, root_arn, sub_arn, ctx).encode())

    bc = sub.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    assert (bc.critical, bc.value.ca, bc.value.path_length) == (True, True, 0), (
        f"basicConstraints (critical, CA, pathlen) was "
        f"{(bc.critical, bc.value.ca, bc.value.path_length)!r}, want (True, True, 0)"
    )

    cns = [a.value for a in sub.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    orgs = [a.value for a in sub.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)]
    assert (cns, orgs) == ([_PASSTHROUGH_CN], [_PASSTHROUGH_ORG]), (
        f"subject CN/O were {cns!r}/{orgs!r}; the ApiPassthrough subject "
        f"{_PASSTHROUGH_CN!r}/{_PASSTHROUGH_ORG!r} must replace the CSR's {_REQUESTED_CN!r}"
    )

    ku = sub.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    set_bits = {
        name for name in ("digital_signature", "content_commitment", "key_encipherment",
                          "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign")
        if getattr(ku, name)
    }
    assert set_bits == {"key_cert_sign", "crl_sign"}, (
        f"keyUsage bits were {sorted(set_bits)!r}, want the passthrough's key_cert_sign, crl_sign"
    )

    assert sub.issuer == root.subject, (
        f"issuer {sub.issuer.rfc4514_string()!r} is not the root's subject "
        f"{root.subject.rfc4514_string()!r}"
    )
    root.public_key().verify(
        sub.signature, sub.tbs_certificate_bytes, padding.PKCS1v15(),
        sub.signature_hash_algorithm,
    )  # raises InvalidSignature unless the root's key signed the subordinate certificate
    assert sub.public_key().public_numbers() == sub_key.public_key().public_numbers(), (
        "the subordinate certificate does not carry the requesting key"
    )

    aki = sub.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value
    root_ski = root.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
    assert aki.key_identifier == root_ski.digest, (
        f"authorityKeyIdentifier {aki.key_identifier.hex() if aki.key_identifier else None!r} "
        f"is not the root's subjectKeyIdentifier {root_ski.digest.hex()!r}"
    )
    lifetime = sub.not_valid_after_utc - sub.not_valid_before_utc
    requested = timedelta(days=_SUB_DAYS)
    assert abs(lifetime - requested) <= timedelta(days=1), (
        f"subordinate certificate spans {lifetime}, not within a day of the requested "
        f"{_SUB_DAYS} days"
    )
    assert sub.not_valid_after_utc <= root.not_valid_after_utc, (
        f"subordinate notAfter {sub.not_valid_after_utc} outlives the root's "
        f"{root.not_valid_after_utc}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
