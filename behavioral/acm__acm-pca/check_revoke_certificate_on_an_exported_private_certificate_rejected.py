"""revoke-certificate-on-an-exported-private-certificate-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from behavioral_harness import tags

CHECK = "revoke-certificate-on-an-exported-private-certificate-rejected"
GROUP = "revocation"
SERVICES = ["acm", "acm-pca"]

_SELF_SIGNED_ROOT = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_PASSPHRASE = b"sim2real-revoke-phrase-5309"


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise with the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    value = None
    while time.monotonic() < stop:
        value = read()
        if done(value):
            return value
        time.sleep(2)
    raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")


def _ca_status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["Status"]


def _retire_ca(pca, arn: str):
    """Disable the CA if ACTIVE, then schedule its deletion; returns once it reads DELETED."""

    def undo() -> None:
        stop = time.monotonic() + 240
        status = None
        while time.monotonic() < stop:
            try:
                status = _ca_status(pca, arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status == "DELETED":
                return
            try:
                if status == "ACTIVE":
                    pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
                else:
                    pca.delete_certificate_authority(
                        CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in (
                        "InvalidStateException", "ConcurrentModificationException"):
                    raise
            time.sleep(2)
        raise AssertionError(f"the private CA still read {status!r} after 240s of teardown")

    return undo


def _forget_cert(acm, arn: str) -> None:
    try:
        acm.delete_certificate(CertificateArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal_of(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _rsa_root_ca(ctx, pca) -> tuple[str, x509.Certificate]:
    """An ACTIVE RSA_2048 root CA signing with SHA256WITHRSA, and its certificate."""
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-xsvc-rvk")[:60],
                        "Organization": "Example Corp"},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="GENERAL_PURPOSE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_retire_ca(pca, arn))
    _wait_for(lambda: _ca_status(pca, arn), lambda s: s == "PENDING_CERTIFICATE",
              budget_s=180, what="the CA reaching PENDING_CERTIFICATE")
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_SELF_SIGNED_ROOT, Validity={"Value": 2, "Type": "YEARS"},
    )["CertificateArn"]

    def fetch():
        try:
            return pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=root_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return None
            raise

    root_pem = _wait_for(fetch, bool, budget_s=120, what="the root certificate")["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=root_pem.encode())
    _wait_for(lambda: _ca_status(pca, arn), lambda s: s == "ACTIVE",
              budget_s=120, what="the CA reaching ACTIVE")
    return arn, x509.load_pem_x509_certificate(root_pem.encode())


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ACM RevokeCertificate refuses a private certificate from a private CA even once exported,
    and the certificate stays ISSUED with no RevokedAt; its export still yields a usable key.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_RevokeCertificate.html
    """
    acm = ctx.client("acm")
    pca = ctx.client("acm-pca")
    ca_arn, root = _rsa_root_ca(ctx, pca)

    domain = f"{ctx.unique_name('sim2real-xsvc-rvk-').lower()}.example.net"
    arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda a=arn: _forget_cert(acm, a))
    issued = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=arn)["Certificate"],
        lambda c: c.get("Status") in ("ISSUED", "FAILED"), budget_s=180,
        what="the private certificate reaching a terminal status")
    assert (issued["Status"], issued["Type"]) == ("ISSUED", "PRIVATE"), (
        f"the private certificate ended {issued['Status']!r}/{issued['Type']!r} "
        f"with FailureReason {issued.get('FailureReason')!r}"
    )

    exported = acm.export_certificate(CertificateArn=arn, Passphrase=_PASSPHRASE)
    leaf = x509.load_pem_x509_certificate(exported["Certificate"].encode())
    key = serialization.load_pem_private_key(exported["PrivateKey"].encode(), password=_PASSPHRASE)
    assert key.public_key().public_numbers() == leaf.public_key().public_numbers(), (
        "the exported private key does not match the exported certificate's public key"
    )
    root.public_key().verify(
        leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())

    got = _refusal_of(lambda: acm.revoke_certificate(
        CertificateArn=arn, RevocationReason="KEY_COMPROMISE"))
    got = (got[0], got[1].replace(arn, "<certificate-arn>"))
    expected = ("ValidationException", "Certificate <certificate-arn> is not a public certificate.")
    assert got == expected, (
        f"RevokeCertificate on the exported private certificate answered {got!r}, "
        f"expected {expected!r}"
    )

    after = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert after["Status"] == "ISSUED" and "RevokedAt" not in after \
        and "RevocationReason" not in after, (
            f"after the refused revoke the certificate read Status {after['Status']!r}, "
            f"RevokedAt present {'RevokedAt' in after!r}, "
            f"RevocationReason {after.get('RevocationReason')!r}"
        )
    again = acm.export_certificate(CertificateArn=arn, Passphrase=_PASSPHRASE)
    again_leaf = x509.load_pem_x509_certificate(again["Certificate"].encode())
    assert again_leaf == leaf, (
        "a second export after the refused revoke returned a different certificate"
    )
    again_key = serialization.load_pem_private_key(
        again["PrivateKey"].encode(), password=_PASSPHRASE)
    assert again_key.public_key().public_numbers() == again_leaf.public_key().public_numbers(), (
        "the second export's private key does not match its certificate's public key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
