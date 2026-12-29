"""repeated-custom-extension-oid-in-passthrough-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeated-custom-extension-oid-in-passthrough-rejected"
GROUP = "templates"
SERVICES = ["acm-pca"]

_ROOT_TPL = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_SUB_TPL = "arn:aws:acm-pca:::template/BlankSubordinateCACertificate_PathLen0_APIPassthrough/V1"
# Two OIDs under the documentation enterprise arc (RFC 5612).
_OID_A = "1.3.6.1.4.1.32473.3.1"
_OID_B = "1.3.6.1.4.1.32473.3.2"
_VALUE_A = b"\x0c\x05alpha"
_VALUE_B = b"\x0c\x04beta"
_REFUSAL = ("ValidationException", "Duplicate custom extensions are not allowed.")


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


def _read_status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"
    ]["Status"]


def _wind_down(pca, arn: str) -> None:
    """ACTIVE -> DISABLED -> DeleteCertificateAuthority(7 days) -> DELETED read back, or raise."""
    status = None
    for _ in range(30):
        try:
            status = _read_status(pca, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        try:
            if status == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            elif status != "CREATING":
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7
                )
        except ClientError as exc:
            # answered while the last status change is still in flight
            if exc.response["Error"]["Code"] != "InvalidStateException":
                raise
        time.sleep(2)
    raise AssertionError(f"CA left in {status!r} instead of DELETED")


def _until_ready(get, what: str, ctx, cap_s: float = 240.0):
    left = ctx.time_left()
    cap = cap_s if left is None else max(10.0, min(cap_s, left - 60.0))
    limit = time.monotonic() + cap
    while True:
        got = get()
        if got:
            return got
        if time.monotonic() > limit:
            raise AssertionError(f"timed out after {cap:.0f}s waiting for {what}")
        time.sleep(2)


def _or_none(call):
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("RequestInProgressException", "InvalidStateException"):
            return None
        raise


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; success raises with the response."""
    try:
        response = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {response!r}")


def _ext(oid: str, der: bytes) -> dict:
    return {"ObjectIdentifier": oid, "Value": base64.b64encode(der).decode()}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """IssueCertificate refuses CustomExtensions that name one OID twice, while two distinct
    OIDs in the same passthrough are both written into the issued certificate.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    pca = ctx.client("acm-pca")
    ca = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-oidrep-")[:64]},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=ca: _wind_down(pca, a))
    _authority_arn(ctx, ca)

    _until_ready(lambda: _read_status(pca, ca) == "PENDING_CERTIFICATE",
                 "PENDING_CERTIFICATE", ctx)
    own_csr = _until_ready(
        lambda: _or_none(lambda: pca.get_certificate_authority_csr(
            CertificateAuthorityArn=ca)["Csr"]),
        "the CA's CSR", ctx,
    )
    own_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca, Csr=own_csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TPL, Validity={"Value": 20, "Type": "DAYS"},
    )["CertificateArn"]
    _certificate_arn(ca, own_arn)
    own_pem = _until_ready(
        lambda: _or_none(lambda: pca.get_certificate(
            CertificateAuthorityArn=ca, CertificateArn=own_arn)),
        "the CA's own certificate", ctx,
    )["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca, Certificate=own_pem.encode()
    )
    _until_ready(lambda: _read_status(pca, ca) == "ACTIVE", "ACTIVE", ctx)

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tier2.example.com")]))
        .sign(rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )

    def issue(customs):
        return _certificate_arn(ca, pca.issue_certificate(
            CertificateAuthorityArn=ca, Csr=csr, SigningAlgorithm="SHA256WITHRSA",
            TemplateArn=_SUB_TPL, Validity={"Value": 2, "Type": "DAYS"},
            ApiPassthrough={"Extensions": {"CustomExtensions": customs}},
        )["CertificateArn"])

    distinct_arn = issue([_ext(_OID_A, _VALUE_A), _ext(_OID_B, _VALUE_B)])
    distinct = x509.load_pem_x509_certificate(_until_ready(
        lambda: _or_none(lambda: pca.get_certificate(
            CertificateAuthorityArn=ca, CertificateArn=distinct_arn)),
        "the two-extension certificate", ctx,
    )["Certificate"].encode())
    carried = {e.oid.dotted_string: e.value.value for e in distinct.extensions
               if e.oid.dotted_string in (_OID_A, _OID_B)}
    assert carried == {_OID_A: _VALUE_A, _OID_B: _VALUE_B}, (
        f"two distinct custom extensions should both be carried as sent; got {carried!r}"
    )

    got = _refused(lambda: issue([_ext(_OID_A, _VALUE_A), _ext(_OID_A, _VALUE_B)]))
    assert got == _REFUSAL, f"one OID given twice was answered {got!r}, want {_REFUSAL!r}"

    # Dropping the repeat restores issuance: the single-OID request is accepted.
    single_arn = issue([_ext(_OID_A, _VALUE_A)])
    single = x509.load_pem_x509_certificate(_until_ready(
        lambda: _or_none(lambda: pca.get_certificate(
            CertificateAuthorityArn=ca, CertificateArn=single_arn)),
        "the single-extension certificate", ctx,
    )["Certificate"].encode())
    kept = [e.value.value for e in single.extensions if e.oid.dotted_string == _OID_A]
    assert kept == [_VALUE_A], f"{_OID_A} should appear once with {_VALUE_A!r}; got {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
