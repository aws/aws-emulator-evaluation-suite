"""private-certificate-issued-through-acm-is-served-by-the-issuing-ca."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from behavioral_harness import tags

CHECK = "private-certificate-issued-through-acm-is-served-by-the-issuing-ca"
GROUP = "data-plane"
SERVICES = ["acm", "acm-pca"]

_SELF_SIGNED_ROOT = "arn:aws:acm-pca:::template/RootCACertificate/V1"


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


def _pca_read(pca, ca_arn: str, cert_arn: str):
    """GetCertificate from the CA, or None while the CA still answers RequestInProgress."""
    try:
        return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RequestInProgressException":
            return None
        raise


def _rsa_root_ca(ctx, pca) -> tuple[str, str]:
    """An ACTIVE RSA_2048 root CA signing with SHA256WITHRSA, and its certificate PEM."""
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-xsvc-held")[:60],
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
    root_pem = _wait_for(lambda: _pca_read(pca, arn, root_arn), bool, budget_s=120,
                         what="the root certificate")["Certificate"]
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=root_pem.encode())
    _wait_for(lambda: _ca_status(pca, arn), lambda s: s == "ACTIVE",
              budget_s=120, what="the CA reaching ACTIVE")
    return arn, root_pem


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A private certificate ACM requests from a CA is held by that CA under the ACM serial: the
    CA's GetCertificate returns the same leaf ACM serves, signed by the CA's key, with its chain.

    Reference: https://docs.aws.amazon.com/privateca/latest/APIReference/API_GetCertificate.html
    """
    acm = ctx.client("acm")
    pca = ctx.client("acm-pca")
    ca_arn, root_pem = _rsa_root_ca(ctx, pca)
    root = x509.load_pem_x509_certificate(root_pem.encode())

    domain = f"{ctx.unique_name('sim2real-xsvc-held-').lower()}.example.net"
    acm_arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda a=acm_arn: _forget_cert(acm, a))
    described = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=acm_arn)["Certificate"],
        lambda c: c.get("Status") in ("ISSUED", "FAILED"), budget_s=180,
        what="the private certificate reaching a terminal status")
    assert (described["Status"], described["Type"]) == ("ISSUED", "PRIVATE"), (
        f"the private certificate ended {described['Status']!r}/{described['Type']!r} "
        f"with FailureReason {described.get('FailureReason')!r}"
    )
    assert described.get("CertificateAuthorityArn") == ca_arn, (
        "DescribeCertificate named a CertificateAuthorityArn other than the issuing CA"
    )

    from_acm = acm.get_certificate(CertificateArn=acm_arn)
    leaf = x509.load_pem_x509_certificate(from_acm["Certificate"].encode())
    serial_hex = format(leaf.serial_number, "x")
    if len(serial_hex) % 2:
        serial_hex = "0" + serial_hex
    acm_serial = described["Serial"]
    assert acm_serial.replace(":", "") == serial_hex, (
        f"DescribeCertificate Serial {acm_serial!r} does not spell the leaf's serial {serial_hex!r}"
    )

    held_arn = f"{ca_arn}/certificate/{serial_hex}"
    held = _wait_for(lambda: _pca_read(pca, ca_arn, held_arn), bool, budget_s=60,
                     what="the CA returning the certificate ACM requested")
    held_leaf = x509.load_pem_x509_certificate(held["Certificate"].encode())
    assert held_leaf == leaf, (
        f"the CA's copy (serial {format(held_leaf.serial_number, 'x')!r}) differs from the "
        f"certificate ACM serves (serial {serial_hex!r})"
    )
    assert held_leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value == domain, (
        f"the CA's copy names CN {held_leaf.subject.rfc4514_string()!r}, expected {domain!r}"
    )
    chain = x509.load_pem_x509_certificates(held["CertificateChain"].encode())
    assert chain == [root], (
        f"the CA returned a chain of {len(chain)} certificate(s), expected exactly its own root"
    )
    root.public_key().verify(
        held_leaf.signature, held_leaf.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())

    gone_arn = f"{ca_arn}/certificate/{'0' * 30}01"
    try:
        stray = pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=gone_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the CA returned {sorted(stray)!r} for a serial it never issued")
    expected = ("ResourceNotFoundException", "Could not find specified certificate.")
    assert got == expected, (
        f"GetCertificate on a serial the CA never issued answered {got!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
