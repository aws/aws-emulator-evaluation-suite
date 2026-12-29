"""root-ca-template-certificate-carries-critical-ca-constraints."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "root-ca-template-certificate-carries-critical-ca-constraints"
GROUP = "templates"
SERVICES = ["acm-pca"]

_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_DELETION_WINDOW_DAYS = 7  # the shortest PermanentDeletionTimeInDays the API accepts
_CA_VALIDITY_DAYS = 30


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


def _ca_state(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"
    ]["Status"]


def _retire(pca, arn: str) -> None:
    """Disable an ACTIVE authority, schedule its deletion at the shortest window, and wait
    until it reads DELETED; raises when it never gets there."""
    for _ in range(30):
        try:
            state = _ca_state(pca, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETED":
            return
        try:
            if state == "ACTIVE":
                pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
            elif state != "CREATING":
                pca.delete_certificate_authority(
                    CertificateAuthorityArn=arn,
                    PermanentDeletionTimeInDays=_DELETION_WINDOW_DAYS,
                )
        except ClientError as exc:
            # a status change still settling is answered with InvalidStateException
            if exc.response["Error"]["Code"] != "InvalidStateException":
                raise
        time.sleep(2)
    raise AssertionError(f"private CA did not reach DELETED; last status {state!r}")


def _until(read, ready, what: str, ctx, cap_s: float = 240.0):
    """Re-read ``read()`` until ``ready(value)``; raises with the last value at the deadline."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(10.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    value = None
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {cap:.0f}s; last read {value!r}")
        time.sleep(2)


def _pending_or_none(call):
    """``call()``, or None while the service answers that the request is still in progress."""
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("RequestInProgressException", "InvalidStateException"):
            return None
        raise


@tags(
    "axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:data-plane",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """A RootCACertificate/V1 certificate marks basic constraints critical with CA TRUE and no
    path length, and key usage critical with exactly digitalSignature, keyCertSign and cRLSign.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/template-definitions.html
    """
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.x509.oid import ExtensionOID, NameOID

    pca = ctx.client("acm-pca")
    common_name = ctx.unique_name("sim2real-rootprof-")[:64]
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": common_name, "Organization": "sim2real"},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire(pca, a))
    _authority_arn(ctx, arn)

    _until(lambda: _ca_state(pca, arn), lambda s: s == "PENDING_CERTIFICATE",
           "status PENDING_CERTIFICATE", ctx)
    csr_pem = _until(
        lambda: _pending_or_none(
            lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
        ),
        bool, "the CA's CSR", ctx,
    )
    csr = x509.load_pem_x509_csr(csr_pem.encode())

    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn,
        Csr=csr_pem.encode(),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_TEMPLATE,
        Validity={"Value": _CA_VALIDITY_DAYS, "Type": "DAYS"},
    )["CertificateArn"]
    _certificate_arn(arn, cert_arn)
    issued = _until(
        lambda: _pending_or_none(
            lambda: pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=cert_arn)
        ),
        bool, "the issued root certificate", ctx,
    )
    cert = x509.load_pem_x509_certificate(issued["Certificate"].encode())

    bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    assert bc.critical is True, f"basicConstraints critical flag was {bc.critical!r}, want True"
    assert bc.value.ca is True, f"basicConstraints CA was {bc.value.ca!r}, want True"
    assert bc.value.path_length is None, (
        f"the root template sets no pathLenConstraint, got {bc.value.path_length!r}"
    )

    ku_ext = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
    assert ku_ext.critical is True, f"keyUsage critical flag was {ku_ext.critical!r}, want True"
    ku = ku_ext.value
    bits = {
        "digital_signature": ku.digital_signature, "content_commitment": ku.content_commitment,
        "key_encipherment": ku.key_encipherment, "data_encipherment": ku.data_encipherment,
        "key_agreement": ku.key_agreement, "key_cert_sign": ku.key_cert_sign,
        "crl_sign": ku.crl_sign,
    }
    granted = {name for name, on in bits.items() if on}
    assert granted == {"digital_signature", "key_cert_sign", "crl_sign"}, (
        f"keyUsage bits were {sorted(granted)!r}, want digital_signature, key_cert_sign, crl_sign"
    )

    present = {e.oid.dotted_string for e in cert.extensions}
    for oid, label in (
        (ExtensionOID.EXTENDED_KEY_USAGE, "extendedKeyUsage"),
        (ExtensionOID.CRL_DISTRIBUTION_POINTS, "cRLDistributionPoints"),
    ):
        assert oid.dotted_string not in present, (
            f"the root template defines no {label}, but the certificate carries one; "
            f"extensions were {sorted(present)!r}"
        )

    assert cert.subject == csr.subject, (
        f"subject {cert.subject.rfc4514_string()!r} is not the CSR's "
        f"{csr.subject.rfc4514_string()!r}"
    )
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == common_name, f"subject CN {cn!r}, want the configured {common_name!r}"
    assert cert.issuer == cert.subject, (
        f"a root certificate is self-issued; issuer {cert.issuer.rfc4514_string()!r}"
    )
    csr.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(),
        cert.signature_hash_algorithm,
    )  # raises InvalidSignature unless the CA's own key signed it

    ski = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
    want_ski = x509.SubjectKeyIdentifier.from_public_key(csr.public_key()).digest
    assert ski.digest == want_ski, (
        f"subjectKeyIdentifier {ski.digest.hex()} is not derived from the CSR key "
        f"({want_ski.hex()})"
    )

    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=issued["Certificate"].encode()
    )
    _until(lambda: _ca_state(pca, arn), lambda s: s == "ACTIVE", "status ACTIVE", ctx)
    installed = pca.get_certificate_authority_certificate(CertificateAuthorityArn=arn)
    got = x509.load_pem_x509_certificate(installed["Certificate"].encode())
    assert got == cert, (
        f"the installed CA certificate (serial {got.serial_number:x}) is not the issued one "
        f"(serial {cert.serial_number:x})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
