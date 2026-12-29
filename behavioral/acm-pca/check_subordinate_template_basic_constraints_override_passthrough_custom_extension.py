"""subordinate-template-basic-constraints-override-passthrough-custom-extension."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subordinate-template-basic-constraints-override-passthrough-custom-extension"
GROUP = "templates"
SERVICES = ["acm-pca"]

_SELF_SIGN_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_PASSTHROUGH_TEMPLATE = (
    "arn:aws:acm-pca:::template/BlankSubordinateCACertificate_PathLen0_APIPassthrough/V1"
)
_BASIC_CONSTRAINTS_OID = "2.5.29.19"
_PRIVATE_OID = "1.3.6.1.4.1.32473.7.1"  # under the documentation enterprise arc (RFC 5612)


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
_PRIVATE_DER = b"\x0c\x0bsim2real-ok"  # a UTF8String
_PASSTHROUGH_PATHLEN = 3


def _authority_status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"
    ]["Status"]


def _shut_down(pca, arn: str) -> None:
    """Disable, schedule deletion at the 7-day minimum, and confirm DELETED reads back."""
    seen = None
    for _ in range(30):
        try:
            seen = _authority_status(pca, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if seen == "DELETED":
            return
        try:
            if seen == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            elif seen != "CREATING":
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7
                )
        except ClientError as exc:
            # the previous transition is still settling
            if exc.response["Error"]["Code"] != "InvalidStateException":
                raise
        time.sleep(2)
    raise AssertionError(f"authority still {seen!r} after its deletion was requested")


def _poll(fn, label: str, ctx, cap_s: float = 240.0):
    left = ctx.time_left()
    cap = cap_s if left is None else max(10.0, min(cap_s, left - 60.0))
    stop = time.monotonic() + cap
    while True:
        out = fn()
        if out:
            return out
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still not available after {cap:.0f}s")
        time.sleep(2)


def _ready(call):
    """``call()``; None while AWS reports the CA or certificate as still being prepared."""
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("RequestInProgressException", "InvalidStateException"):
            return None
        raise


@tags(
    "axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """A basicConstraints CustomExtension in ApiPassthrough loses to the template's critical
    CA TRUE pathlen 0, while a private-OID CustomExtension in the same call is carried as sent.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/template-order-of-operations.html
    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/template-definitions.html
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.x509.oid import ExtensionOID, NameOID

    pca = ctx.client("acm-pca")
    issuer_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-bcwins-")[:64]},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=issuer_arn: _shut_down(pca, a))
    _authority_arn(ctx, issuer_arn)

    _poll(lambda: _authority_status(pca, issuer_arn) == "PENDING_CERTIFICATE",
          "PENDING_CERTIFICATE status", ctx)
    own_csr = _poll(
        lambda: _ready(lambda: pca.get_certificate_authority_csr(
            CertificateAuthorityArn=issuer_arn)["Csr"]),
        "the authority's CSR", ctx,
    )
    self_arn = pca.issue_certificate(
        CertificateAuthorityArn=issuer_arn, Csr=own_csr.encode(),
        SigningAlgorithm="SHA256WITHRSA", TemplateArn=_SELF_SIGN_TEMPLATE,
        Validity={"Value": 20, "Type": "DAYS"},
    )["CertificateArn"]
    _certificate_arn(issuer_arn, self_arn)
    self_pem = _poll(
        lambda: _ready(lambda: pca.get_certificate(
            CertificateAuthorityArn=issuer_arn, CertificateArn=self_arn)),
        "the self-signed certificate", ctx,
    )["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=issuer_arn, Certificate=self_pem.encode()
    )
    _poll(lambda: _authority_status(pca, issuer_arn) == "ACTIVE", "ACTIVE status", ctx)
    issuer_cert = x509.load_pem_x509_certificate(self_pem.encode())

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca-two.example.org")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    wider = x509.BasicConstraints(ca=True, path_length=_PASSTHROUGH_PATHLEN).public_bytes()
    issued_arn = pca.issue_certificate(
        CertificateAuthorityArn=issuer_arn,
        Csr=request,
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_PASSTHROUGH_TEMPLATE,
        Validity={"Value": 2, "Type": "DAYS"},
        ApiPassthrough={"Extensions": {"CustomExtensions": [
            {"ObjectIdentifier": _BASIC_CONSTRAINTS_OID,
             "Value": base64.b64encode(wider).decode(), "Critical": True},
            {"ObjectIdentifier": _PRIVATE_OID,
             "Value": base64.b64encode(_PRIVATE_DER).decode(), "Critical": True},
        ]}},
    )["CertificateArn"]
    _certificate_arn(issuer_arn, issued_arn)
    issued_pem = _poll(
        lambda: _ready(lambda: pca.get_certificate(
            CertificateAuthorityArn=issuer_arn, CertificateArn=issued_arn)),
        "the subordinate certificate", ctx,
    )["Certificate"]
    cert = x509.load_pem_x509_certificate(issued_pem.encode())

    oids = [e.oid.dotted_string for e in cert.extensions]
    assert oids.count(_BASIC_CONSTRAINTS_OID) == 1, (
        f"want exactly one basicConstraints extension, the certificate lists {oids!r}"
    )
    bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    assert (bc.critical, bc.value.ca, bc.value.path_length) == (True, True, 0), (
        f"basicConstraints (critical, CA, pathlen) is "
        f"{(bc.critical, bc.value.ca, bc.value.path_length)!r}; the template's (True, True, 0) "
        f"must win over the passthrough's pathlen {_PASSTHROUGH_PATHLEN}"
    )

    private = [e for e in cert.extensions if e.oid.dotted_string == _PRIVATE_OID]
    assert len(private) == 1, f"private extension {_PRIVATE_OID} missing; extensions {oids!r}"
    assert private[0].critical is True, (
        f"private extension critical flag {private[0].critical!r}, sent True"
    )
    assert private[0].value.value == _PRIVATE_DER, (
        f"private extension value {private[0].value.value!r}, sent {_PRIVATE_DER!r}"
    )

    assert cert.issuer == issuer_cert.subject, (
        f"issuer {cert.issuer.rfc4514_string()!r}, want {issuer_cert.subject.rfc4514_string()!r}"
    )
    issuer_cert.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(),
        cert.signature_hash_algorithm,
    )  # raises InvalidSignature unless the authority's key signed it


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
