"""issued-certificate-certifies-the-callers-own-key-pair."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "issued-certificate-certifies-the-callers-own-key-pair"
GROUP = "issuance"
SERVICES = ["acm-pca"]

_DELETION_WINDOW_DAYS = 7
_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_LEAF_TEMPLATE = "arn:aws:acm-pca:::template/EndEntityCertificate/V1"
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
            "Subject": {"CommonName": ctx.unique_name("sim2real-ownkey")[:64]},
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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """IssueCertificate certifies the key pair the caller generated outside the service: the
    issued certificate holds that public key, chains to the CA and verifies the caller's own
    signature, and a second issue of that CSR certifies the same key under a new serial.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PcaIssueCert.html
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    pca = ctx.client("acm-pca")
    ca_arn, root_pem = _active_root(ctx, pca)
    root = x509.load_pem_x509_certificate(root_pem.encode())

    key = ec.generate_private_key(ec.SECP256R1())
    leaf_cn = ctx.unique_name("sim2real-leaf")[:64]
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, leaf_cn)]))
        .sign(key, hashes.SHA256())
    )
    csr_pem = request.public_bytes(serialization.Encoding.PEM)
    cert_arn = _certificate_arn(ca_arn, pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr_pem, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_LEAF_TEMPLATE, Validity={"Value": _LEAF_DAYS, "Type": "DAYS"},
    ))
    leaf = x509.load_pem_x509_certificate(_signed(pca, ca_arn, cert_arn).encode())
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    leaf_key = leaf.public_key().public_bytes(serialization.Encoding.DER, spki)
    own_key = key.public_key().public_bytes(serialization.Encoding.DER, spki)
    assert leaf_key == own_key, (
        f"the issued certificate holds a {len(leaf_key)}-byte key that is not the "
        f"{len(own_key)}-byte key the caller generated"
    )
    leaf.verify_directly_issued_by(root)
    challenge = f"possession-{leaf_cn}".encode()
    signature = key.sign(challenge, ec.ECDSA(hashes.SHA256()))
    leaf.public_key().verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
    leaf_cns = [a.value for a in leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    assert leaf_cns == [leaf_cn], f"issued subject CN {leaf_cns!r}, the CSR asked for {[leaf_cn]!r}"

    root_key = root.public_key().public_bytes(serialization.Encoding.DER, spki)
    assert root_key != own_key, "the issued certificate holds the CA's own key, not the caller's"

    # A request differing only in validity, so it is a new issuance rather than a repeat.
    again = _certificate_arn(ca_arn, pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr_pem, SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_LEAF_TEMPLATE, Validity={"Value": _LEAF_DAYS - 1, "Type": "DAYS"},
    ))
    second = x509.load_pem_x509_certificate(_signed(pca, ca_arn, again).encode())
    assert second.public_key().public_bytes(serialization.Encoding.DER, spki) == own_key, (
        "the reissued certificate does not hold the caller's key"
    )
    assert second.serial_number != leaf.serial_number, (
        f"two issues of the same CSR with different validity share serial {leaf.serial_number:x}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
