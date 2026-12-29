"""blank-critical-basic-constraints-template-takes-key-usage-from-a-custom-extension."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blank-critical-basic-constraints-template-takes-key-usage-from-a-custom-extension"
GROUP = "templates"
SERVICES = ["acm-pca"]

_ROOT = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_BLANK_CRITICAL_BC = (
    "arn:aws:acm-pca:::template/BlankEndEntityCertificate_CriticalBasicConstraints_APIPassthrough/V1"
)
_SIGNING = "SHA256WITHECDSA"
_MIN_RETENTION_DAYS = 7
# The whole teardown fits inside the runner's cleanup budget.
_TEARDOWN_S = 45.0
_KEY_USAGE_OID = "2.5.29.15"
# Matter vendor id and product id subject attributes.
_VID_OID = "1.3.6.1.4.1.37244.2.1"
_PID_OID = "1.3.6.1.4.1.37244.2.2"
_KU_FLAGS = (
    "digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
    "key_agreement", "key_cert_sign", "crl_sign",
)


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


def _cert_arn_ok(ca_arn, cert_arn, label):
    """Assert the certificate ARN is the CA's ARN, then /certificate/ and 32 hex digits."""
    assert re.fullmatch(re.escape(ca_arn) + r"/certificate/[0-9a-f]{32}", cert_arn), (
        f"IssueCertificate {label} returned {cert_arn!r}, not a certificate ARN under the CA")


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
    _cert_arn_ok(ca_arn, root_arn, "for the CA's own CSR")
    ca_cert = _fetch(pca, ca_arn, root_arn, _left(ctx, 180))
    from cryptography.hazmat.primitives import serialization

    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn,
        Certificate=ca_cert.public_bytes(serialization.Encoding.PEM))
    _until(lambda: _status(pca, ca_arn), lambda s: s == "ACTIVE",
           budget_s=_left(ctx, 180), what="CA ACTIVE")
    return ca_cert


def _ec_csr(common_name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    req = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return req.public_bytes(serialization.Encoding.PEM)


def _signature_only_key_usage():
    """Base64 of the DER KeyUsage value that sets digitalSignature and nothing else."""
    from cryptography import x509

    ku = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
        encipher_only=False, decipher_only=False,
    )
    return base64.b64encode(ku.public_bytes()).decode("ascii")


def _extension(cert, cls):
    from cryptography import x509

    try:
        return cert.extensions.get_extension_for_class(cls)
    except x509.ExtensionNotFound:
        return None


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Under BlankEndEntityCertificate_CriticalBasicConstraints_APIPassthrough/V1 a device
    attestation certificate gets its critical key usage only from a KeyUsage CustomExtension,
    beside critical CA:FALSE and the API-passed Matter subject; without the extension it has none.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/JavaApiCBC-DeviceAttestationCertificate.html
    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/template-definitions.html
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    pca = ctx.client("acm-pca")
    ca_cn = ctx.unique_name("sim2real-dac-ca-")[:64]
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1", "SigningAlgorithm": _SIGNING,
            "Subject": {"CommonName": ca_cn, "Organization": "Example Corp"},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=ca_arn: _retire(pca, a))
    ca_form = rf"arn:[^:]+:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    assert re.fullmatch(ca_form, ca_arn), f"CreateCertificateAuthority returned {ca_arn!r}"

    ca_cert = _activate(ctx, pca, ca_arn)

    csr_pem = _ec_csr("csr-subject.example.com")
    subject = {"CustomAttributes": [
        {"ObjectIdentifier": NameOID.COMMON_NAME.dotted_string, "Value": "Example Corp DAC 0001"},
        {"ObjectIdentifier": _VID_OID, "Value": "FFF1"},
        {"ObjectIdentifier": _PID_OID, "Value": "8000"},
    ]}
    with_ku = {"Subject": subject, "Extensions": {"CustomExtensions": [
        {"ObjectIdentifier": _KEY_USAGE_OID, "Value": _signature_only_key_usage(),
         "Critical": True},
    ]}}
    issued = {}
    for label, passthrough in (("with", with_ku), ("without", {"Subject": subject})):
        cert_arn = pca.issue_certificate(
            CertificateAuthorityArn=ca_arn, Csr=csr_pem, SigningAlgorithm=_SIGNING,
            TemplateArn=_BLANK_CRITICAL_BC, Validity={"Value": 1, "Type": "DAYS"},
            ApiPassthrough=passthrough)["CertificateArn"]
        _cert_arn_ok(ca_arn, cert_arn, f"{label} the extension")
        issued[label] = _fetch(pca, ca_arn, cert_arn, _left(ctx, 180))

    for label, cert in issued.items():
        bc = _extension(cert, x509.BasicConstraints)
        assert bc is not None and (bc.critical, bc.value.ca) == (True, False), (
            f"certificate {label} the extension: basic constraints {bc!r}, expected critical CA:FALSE")
        names = [(a.oid.dotted_string, a.value) for a in cert.subject]
        assert names == [(NameOID.COMMON_NAME.dotted_string, "Example Corp DAC 0001"), (_VID_OID, "FFF1"),
                         (_PID_OID, "8000")], (
            f"certificate {label} the extension: subject {names!r} is not the API-passed one")
        assert not cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME), (
            f"certificate {label} the extension took an organization into its subject")
        assert _extension(cert, x509.ExtendedKeyUsage) is None, (
            f"certificate {label} the extension carries an extended key usage it was never given")
        cert.verify_directly_issued_by(ca_cert)

    ku = _extension(issued["with"], x509.KeyUsage)
    assert ku is not None, "the KeyUsage CustomExtension produced no key usage extension"
    flags = {f for f in _KU_FLAGS if getattr(ku.value, f)}
    assert (ku.critical, flags) == (True, {"digital_signature"}), (
        f"key usage from the CustomExtension was critical={ku.critical!r} {sorted(flags)!r}, "
        f"expected critical digital_signature only")
    bare = _extension(issued["without"], x509.KeyUsage)
    assert bare is None, f"without the CustomExtension the template still set key usage {bare!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
