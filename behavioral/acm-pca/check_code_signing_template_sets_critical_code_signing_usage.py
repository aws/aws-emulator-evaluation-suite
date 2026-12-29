"""code-signing-template-sets-critical-code-signing-usage."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-signing-template-sets-critical-code-signing-usage"
GROUP = "templates"
SERVICES = ["acm-pca"]

_DELETION_WINDOW_DAYS = 7
_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_CODE_SIGNING_TEMPLATE = "arn:aws:acm-pca:::template/CodeSigningCertificate/V1"
_END_ENTITY_TEMPLATE = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"
_LEAF_DAYS = 5
_STEP_BUDGET_S = 240.0
_RETIRE_BUDGET_S = 50.0


def _wait_for(read, done, budget_s, what):
    """Call ``read`` until ``done`` holds for its answer; raise naming ``what`` when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last answer {answer!r}")
        time.sleep(2)


def _ca_status(pca, arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]


def _retire_ca(pca, arn):
    """Disable the CA if active, schedule its deletion at the shortest window, and read DELETED."""
    deadline = time.monotonic() + _RETIRE_BUDGET_S
    while True:
        try:
            status = _ca_status(pca, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"certificate authority {arn} still {status!r}, not DELETED")
        if status == "ACTIVE":
            pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
        elif status in ("PENDING_CERTIFICATE", "DISABLED", "FAILED"):
            pca.delete_certificate_authority(
                CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=_DELETION_WINDOW_DAYS
            )
        time.sleep(2)


def _pending_read(call):
    """The answer of ``call``, or None while the service still answers RequestInProgressException."""
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RequestInProgressException":
            return None
        raise


def _signed(pca, ca_arn, cert_arn):
    got = _wait_for(
        lambda: _pending_read(lambda: pca.get_certificate(
            CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)),
        lambda a: a is not None, _STEP_BUDGET_S, f"signing of {cert_arn}",
    )
    return got["Certificate"]


def _certificate_arn(ca_arn, answer):
    """The CertificateArn of an IssueCertificate answer: the CA's ARN, ``/certificate/``, 32 hex digits."""
    arn = answer["CertificateArn"]
    assert re.fullmatch(rf"{re.escape(ca_arn)}/certificate/[0-9a-f]{{32}}", arn), (
        f"IssueCertificate returned the certificate ARN {arn.replace(ca_arn, '<ca-arn>')!r}"
    )
    return arn


def _active_root(ctx, pca):
    """A short-lived-mode root CA, activated with its own self-signed certificate."""
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-codesign")[:64]},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire_ca(pca, a))
    shape = rf"arn:[^:]+:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"CreateCertificateAuthority returned an ARN of shape {arn!r}"
    csr = _wait_for(
        lambda: _pending_read(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)),
        lambda a: a is not None, _STEP_BUDGET_S, "the CA's own CSR",
    )["Csr"]
    root_arn = _certificate_arn(arn, pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TEMPLATE, Validity={"Value": 2, "Type": "YEARS"},
    ))
    root_pem = _signed(pca, arn, root_arn)
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=arn, Certificate=root_pem.encode())
    _wait_for(lambda: _ca_status(pca, arn), lambda s: s == "ACTIVE", _STEP_BUDGET_S, "CA activation")
    return arn, root_pem


def _leaf_from(pca, ca_arn, csr_pem, template):
    cert_arn = _certificate_arn(ca_arn, pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr_pem, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=template, Validity={"Value": _LEAF_DAYS, "Type": "DAYS"},
    ))
    return _signed(pca, ca_arn, cert_arn)


def _usages(cert):
    """``(eku_critical, eku_oids, ku_critical, ku_flags)`` read from the certificate's extensions."""
    from cryptography import x509

    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage)
    flags = {
        name for name in ("digital_signature", "content_commitment", "key_encipherment",
                          "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign")
        if getattr(ku.value, name)
    }
    return eku.critical, sorted(o.dotted_string for o in eku.value), ku.critical, sorted(flags)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A certificate issued under CodeSigningCertificate/V1 carries a critical extended key usage of
    code signing alone and a critical digital-signature key usage, whatever usages its CSR asked
    for; the same CSR under EndEntityCertificate/V1 gets non-critical TLS server and client usage.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/template-definitions.html
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    pca = ctx.client("acm-pca")
    ca_arn, root_pem = _active_root(ctx, pca)
    root = x509.load_pem_x509_certificate(root_pem.encode())

    # The CSR asks for usages the code-signing template does not grant, so a template that
    # copied CSR extensions would be visible in the issued certificate.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, ctx.unique_name("sim2real-signer")[:64]),
        ]))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=True,
            data_encipherment=True, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=False)
        .sign(key, hashes.SHA256())
    )
    csr_pem = request.public_bytes(serialization.Encoding.PEM)

    signer = x509.load_pem_x509_certificate(
        _leaf_from(pca, ca_arn, csr_pem, _CODE_SIGNING_TEMPLATE).encode())
    eku_critical, eku_oids, ku_critical, ku_flags = _usages(signer)
    code_signing = ExtendedKeyUsageOID.CODE_SIGNING.dotted_string
    assert eku_critical is True, "the code-signing certificate's extended key usage is not critical"
    assert eku_oids == [code_signing], (
        f"the code-signing certificate's extended key usages are {eku_oids!r}, "
        f"expected only code signing {code_signing!r}"
    )
    assert ku_critical is True, "the code-signing certificate's key usage is not critical"
    assert ku_flags == ["digital_signature"], (
        f"the code-signing certificate's key usage is {ku_flags!r}, expected only digital_signature"
    )
    constraints = signer.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert constraints.ca is False, "the code-signing certificate is marked as a CA"
    aki = signer.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    root_ski = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    assert aki.key_identifier == root_ski.digest, (
        "the code-signing certificate's authority key identifier is not the CA's subject key identifier"
    )
    signer.verify_directly_issued_by(root)

    # The twin: the same CSR under the end-entity template, from the same CA.
    tls = x509.load_pem_x509_certificate(
        _leaf_from(pca, ca_arn, csr_pem, _END_ENTITY_TEMPLATE).encode())
    tls_eku_critical, tls_eku, tls_ku_critical, tls_ku = _usages(tls)
    expected_tls = sorted([ExtendedKeyUsageOID.SERVER_AUTH.dotted_string,
                           ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string])
    assert tls_eku_critical is False, "the end-entity certificate's extended key usage is critical"
    assert tls_eku == expected_tls, (
        f"the end-entity certificate's extended key usages are {tls_eku!r}, expected {expected_tls!r}"
    )
    assert tls_ku_critical is True, "the end-entity certificate's key usage is not critical"
    assert tls_ku == ["digital_signature", "key_encipherment"], (
        f"the end-entity certificate's key usage is {tls_ku!r}, "
        f"expected digital_signature and key_encipherment"
    )
    assert code_signing not in tls_eku, "the end-entity template granted code signing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
