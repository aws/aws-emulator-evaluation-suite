"""root-ca-subject-of-custom-object-identifiers-signs-as-requested."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "root-ca-subject-of-custom-object-identifiers-signs-as-requested"
GROUP = "subject"
SERVICES = ["acm-pca"]

_DELETION_WINDOW_DAYS = 7
_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_LEAF_TEMPLATE = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"
_LEAF_DAYS = 5
_STEP_BUDGET_S = 240.0
_RETIRE_BUDGET_S = 50.0
# An object identifier under the UUID arc (2.25), which needs no registration.
_PRIVATE_OID = "2.25.329800735698586629295641978511506172918"
_CN_OID = "2.5.4.3"
_ORG_OID = "2.5.4.10"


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


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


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


def _create_root(ctx, pca, subject):
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048", "SigningAlgorithm": "SHA256WITHRSA", "Subject": subject,
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire_ca(pca, a))
    shape = rf"arn:[^:]+:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"CreateCertificateAuthority returned an ARN of shape {arn!r}"
    return arn


def _rdns(name):
    """The name as ``[(oid, value), ...]`` in encoded order, one attribute per RDN."""
    return [(a.oid.dotted_string, a.value) for a in name]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A root CA whose subject is given only as custom object identifiers puts exactly those
    attributes, in order, into its CSR, its self-signed certificate and its leaves' issuer, while
    a subject mixing them with a standard attribute is refused with InvalidArgsException.

    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_ASN1Subject.html
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    pca = ctx.client("acm-pca")
    cn = ctx.unique_name("sim2real-oidca")[:64]
    label = f"unit-{cn}"[:64]
    custom = [
        {"ObjectIdentifier": _CN_OID, "Value": cn},
        {"ObjectIdentifier": _ORG_OID, "Value": "sim2real example"},
        {"ObjectIdentifier": _PRIVATE_OID, "Value": label},
    ]
    wanted = [(a["ObjectIdentifier"], a["Value"]) for a in custom]

    # A standard attribute beside custom ones is refused before anything is created.
    mixed = _refusal(lambda: _create_root(
        ctx, pca, {"CommonName": cn, "CustomAttributes": custom[2:]}))
    assert mixed == (
        "InvalidArgsException",
        "Subject can either have standard attributes or custom attributes but not both.",
    ), (
        f"a subject of CommonName plus a custom attribute answered {mixed!r}"
    )

    arn = _create_root(ctx, pca, {"CustomAttributes": custom})
    described = pca.describe_certificate_authority(CertificateAuthorityArn=arn)["CertificateAuthority"]
    echoed = described["CertificateAuthorityConfiguration"]["Subject"]
    assert echoed == {"CustomAttributes": custom}, f"the CA describes its subject as {echoed!r}"

    csr_pem = _wait_for(
        lambda: _pending_read(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)),
        lambda a: a is not None, _STEP_BUDGET_S, "the CA's own CSR",
    )["Csr"]
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    assert _rdns(csr.subject) == wanted, f"the CA's CSR subject is {_rdns(csr.subject)!r}, expected {wanted!r}"
    assert csr.is_signature_valid, "the CA's CSR does not verify under its own key"

    root_arn = _certificate_arn(arn, pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr_pem.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_ROOT_TEMPLATE, Validity={"Value": 2, "Type": "YEARS"},
    ))
    root_pem = _signed(pca, arn, root_arn)
    root = x509.load_pem_x509_certificate(root_pem.encode())
    assert _rdns(root.subject) == wanted, f"the CA certificate subject is {_rdns(root.subject)!r}"
    assert root.issuer == root.subject, "the root CA certificate is not self-issued"
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=arn, Certificate=root_pem.encode())
    _wait_for(lambda: _ca_status(pca, arn), lambda s: s == "ACTIVE", _STEP_BUDGET_S, "CA activation")

    key = ec.generate_private_key(ec.SECP256R1())
    leaf_request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"leaf-{cn}"[:64])]))
        .sign(key, hashes.SHA256())
    )
    leaf_arn = _certificate_arn(arn, pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=leaf_request.public_bytes(serialization.Encoding.PEM),
        SigningAlgorithm="SHA256WITHRSA", TemplateArn=_LEAF_TEMPLATE,
        Validity={"Value": _LEAF_DAYS, "Type": "DAYS"},
    ))
    leaf = x509.load_pem_x509_certificate(_signed(pca, arn, leaf_arn).encode())
    assert _rdns(leaf.issuer) == wanted, f"the leaf's issuer is {_rdns(leaf.issuer)!r}, expected {wanted!r}"
    leaf.verify_directly_issued_by(root)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
