"""ca-csr-read-rejected-while-deleted-then-restored-unchanged."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from behavioral_harness import tags

CHECK = "ca-csr-read-rejected-while-deleted-then-restored-unchanged"
GROUP = "lifecycle"
SERVICES = ["acm-pca"]

_SELF_SIGNED = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_GONE = ("ResourceNotFoundException",)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"
    ]["Status"]


def _await_status(pca, arn: str, want: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    seen = _status(pca, arn)
    while seen != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"CA status stayed {seen!r}; expected {want!r}")
        time.sleep(2)
        seen = _status(pca, arn)


def _while_in_progress(fn, budget_s: float = 120.0):
    """Repeat ``fn`` while the service answers RequestInProgressException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


def _retire(pca, arn: str) -> None:
    """Disable the CA if it is active, then delete it with the shortest restore window."""
    state = _status(pca, arn)
    if state == "DELETED":
        return
    if state == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


def _csr(pca, arn: str) -> str:
    return _while_in_progress(
        lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
    )


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CA's CSR stays byte-identical through activation and disabling, is refused while the CA
    is DELETED, and is served again unchanged once the CA is restored.
    """
    pca = ctx.client("acm-pca")
    common_name = ctx.unique_name("sim2real-csrlife")[:60]

    arn = pca.create_certificate_authority(
        CertificateAuthorityType="ROOT",
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": common_name, "Organization": "Example Corp"},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _retire(pca, a), *_GONE))
    ca_arn_form = (
        rf"arn:aws:acm-pca:{re.escape(ctx.region)}:{ctx.account}:certificate-authority/{_UUID}"
    )
    assert re.fullmatch(ca_arn_form, arn), (
        f"CreateCertificateAuthority returned a {len(arn)}-char ARN that is not "
        "arn:aws:acm-pca:<region>:<account>:certificate-authority/<uuid>"
    )
    _await_status(pca, arn, "PENDING_CERTIFICATE")

    pending_csr = _csr(pca, arn)
    request = x509.load_pem_x509_csr(pending_csr.encode())
    names = request.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    assert [n.value for n in names] == [common_name], (
        f"CSR subject CN is {[n.value for n in names]!r}, expected [{common_name!r}]"
    )
    assert request.is_signature_valid, "the CSR's self-signature does not verify"

    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn,
        Csr=pending_csr.encode(),
        SigningAlgorithm="SHA256WITHECDSA",
        TemplateArn=_SELF_SIGNED,
        Validity={"Value": 2, "Type": "YEARS"},
    )["CertificateArn"]
    assert re.fullmatch(rf"{re.escape(arn)}/certificate/[0-9a-f]{{32}}", cert_arn), (
        f"IssueCertificate returned a {len(cert_arn)}-char ARN that is not "
        "<CA ARN>/certificate/<32 hex>"
    )
    ca_pem = _while_in_progress(
        lambda: pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=cert_arn)
    )["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=ca_pem.encode()
    )
    _await_status(pca, arn, "ACTIVE")

    der = serialization.Encoding.DER
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    ca_key = x509.load_pem_x509_certificate(ca_pem.encode()).public_key().public_bytes(der, spki)
    assert ca_key == request.public_key().public_bytes(der, spki), (
        "the activated CA certificate carries a public key other than the CSR's"
    )
    active_csr = _csr(pca, arn)
    assert active_csr == pending_csr, (
        f"CSR changed on activation: {len(pending_csr)} -> {len(active_csr)} chars"
    )

    pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    _await_status(pca, arn, "DISABLED")
    assert _csr(pca, arn) == pending_csr, "CSR changed when the CA was disabled"

    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    _await_status(pca, arn, "DELETED")
    got = _refusal(lambda: pca.get_certificate_authority_csr(CertificateAuthorityArn=arn))
    deleted_msg = ("The certificate authority is in the DELETED state and must be restored to "
                   "complete this action.")
    assert got == ("InvalidStateException", deleted_msg), (
        f"CSR read on a DELETED CA answered {got!r}"
    )

    pca.restore_certificate_authority(CertificateAuthorityArn=arn)
    _await_status(pca, arn, "DISABLED")
    restored_csr = _csr(pca, arn)
    assert restored_csr == pending_csr, (
        f"CSR after restore differs from the original: {len(restored_csr)} chars vs "
        f"{len(pending_csr)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
