"""custom-extension-repeating-passthrough-key-usage-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-extension-repeating-passthrough-key-usage-rejected"
GROUP = "templates"
SERVICES = ["acm-pca"]

_ROOT_TEMPLATE_ARN = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_BLANK_SUB_ARN = (
    "arn:aws:acm-pca:::template/BlankSubordinateCACertificate_PathLen0_APIPassthrough/V1"
)
_KEY_USAGE_OID = "2.5.29.15"
_SIDE_OID = "1.3.6.1.4.1.32473.9.4"  # documentation enterprise arc (RFC 5612)
_SIDE_DER = b"\x0c\x04side"
_DUPLICATE_MESSAGE = (
    "Duplicate extension. An extension cannot be set in CustomExtensions if already set as a "
    "standard extension."
)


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


def _ca_status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"
    ]["Status"]


def _remove_ca(pca, arn: str) -> None:
    """Bring the CA to DELETED (disable first, 7-day window); a CA that never gets there raises."""
    current = None
    for _ in range(30):
        try:
            current = _ca_status(pca, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if current == "DELETED":
            return
        try:
            if current == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            elif current != "CREATING":
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7
                )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidStateException":  # still transitioning
                raise
        time.sleep(2)
    raise AssertionError(f"CA did not reach DELETED; it reads {current!r}")


def _await(get, label: str, ctx, cap_s: float = 240.0):
    left = ctx.time_left()
    cap = cap_s if left is None else max(10.0, min(cap_s, left - 60.0))
    end = time.monotonic() + cap
    while True:
        value = get()
        if value:
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label}: not ready after {cap:.0f}s")
        time.sleep(2)


def _not_yet(call):
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("RequestInProgressException", "InvalidStateException"):
            return None
        raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call raises naming what it returned."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """IssueCertificate refuses an ApiPassthrough that sets KeyUsage and also a KeyUsage-OID
    CustomExtension; the same KeyUsage beside a CustomExtension of another OID is issued.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtensionOID, NameOID

    pca = ctx.client("acm-pca")
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-kudup-")[:64]},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=ca_arn: _remove_ca(pca, a))
    _authority_arn(ctx, ca_arn)

    _await(lambda: _ca_status(pca, ca_arn) == "PENDING_CERTIFICATE", "PENDING_CERTIFICATE", ctx)
    ca_csr = _await(
        lambda: _not_yet(lambda: pca.get_certificate_authority_csr(
            CertificateAuthorityArn=ca_arn)["Csr"]),
        "CA CSR", ctx,
    )
    ca_cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=ca_csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TEMPLATE_ARN, Validity={"Value": 20, "Type": "DAYS"},
    )["CertificateArn"]
    _certificate_arn(ca_arn, ca_cert_arn)
    ca_pem = _await(
        lambda: _not_yet(lambda: pca.get_certificate(
            CertificateAuthorityArn=ca_arn, CertificateArn=ca_cert_arn)),
        "CA certificate", ctx,
    )["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=ca_pem.encode()
    )
    _await(lambda: _ca_status(pca, ca_arn) == "ACTIVE", "ACTIVE", ctx)

    subject_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuing.example.net")]))
        .sign(subject_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    standard_ku = {"KeyCertSign": True, "CRLSign": True}
    ku_der = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
        encipher_only=False, decipher_only=False,
    ).public_bytes()

    def issue(custom):
        return _certificate_arn(ca_arn, pca.issue_certificate(
            CertificateAuthorityArn=ca_arn, Csr=csr, SigningAlgorithm="SHA256WITHRSA",
            TemplateArn=_BLANK_SUB_ARN, Validity={"Value": 2, "Type": "DAYS"},
            ApiPassthrough={"Extensions": {"KeyUsage": standard_ku, "CustomExtensions": [custom]}},
        )["CertificateArn"])

    # Legal neighbour first: the same standard KeyUsage, the custom extension on another OID.
    ok_arn = issue({"ObjectIdentifier": _SIDE_OID, "Value": base64.b64encode(_SIDE_DER).decode()})
    ok = x509.load_pem_x509_certificate(_await(
        lambda: _not_yet(lambda: pca.get_certificate(
            CertificateAuthorityArn=ca_arn, CertificateArn=ok_arn)),
        "control certificate", ctx,
    )["Certificate"].encode())
    ku = ok.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    assert (ku.key_cert_sign, ku.crl_sign, ku.digital_signature) == (True, True, False), (
        f"control keyUsage (keyCertSign, cRLSign, digitalSignature) was "
        f"{(ku.key_cert_sign, ku.crl_sign, ku.digital_signature)!r}, want (True, True, False)"
    )
    side = [e for e in ok.extensions if e.oid.dotted_string == _SIDE_OID]
    assert len(side) == 1 and side[0].value.value == _SIDE_DER, (
        f"control certificate should carry {_SIDE_OID} = {_SIDE_DER!r}; got {side!r}"
    )

    code, message = _refusal(lambda: issue(
        {"ObjectIdentifier": _KEY_USAGE_OID, "Value": base64.b64encode(ku_der).decode()}
    ))
    assert (code, message) == ("ValidationException", _DUPLICATE_MESSAGE), (
        f"a KeyUsage CustomExtension beside the standard KeyUsage gave {(code, message)!r}, "
        f"want ('ValidationException', {_DUPLICATE_MESSAGE!r})"
    )

    # Without the standard KeyUsage the same CustomExtension is no duplicate, and it is issued.
    alone_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_BLANK_SUB_ARN, Validity={"Value": 2, "Type": "DAYS"},
        ApiPassthrough={"Extensions": {"CustomExtensions": [
            {"ObjectIdentifier": _KEY_USAGE_OID, "Value": base64.b64encode(ku_der).decode()}
        ]}},
    )["CertificateArn"]
    _certificate_arn(ca_arn, alone_arn)
    alone = x509.load_pem_x509_certificate(_await(
        lambda: _not_yet(lambda: pca.get_certificate(
            CertificateAuthorityArn=ca_arn, CertificateArn=alone_arn)),
        "custom-only certificate", ctx,
    )["Certificate"].encode())
    cku = alone.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    assert (cku.digital_signature, cku.key_cert_sign, cku.crl_sign) == (True, False, False), (
        f"custom keyUsage (digitalSignature, keyCertSign, cRLSign) was "
        f"{(cku.digital_signature, cku.key_cert_sign, cku.crl_sign)!r}, want (True, False, False)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
