"""acm-get-certificate-chain-is-the-issuing-ca-and-refuses-its-ca-form-arn."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

from behavioral_harness import tags

CHECK = "acm-get-certificate-chain-is-the-issuing-ca-and-refuses-its-ca-form-arn"
GROUP = "data-plane"
SERVICES = ["acm", "acm-pca"]

_SELF_SIGNED_ROOT = "arn:aws:acm-pca:::template/RootCACertificate/V1"


def _wait_for(read, done, *, budget_s, what):
    """Re-read until done(value) holds; raise with the last value once budget_s is spent."""
    give_up = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"{what}: not reached in {budget_s}s, last read {seen!r}")
        time.sleep(2)


def _refusal(call):
    """(code, message) of the error call() raises; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ca_status(pca, ca_arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)["CertificateAuthority"]["Status"]


def _retire_ca(pca, ca_arn):
    """Cleanup: disable the CA if it is ACTIVE, schedule its deletion, and wait for DELETED."""

    def retire():
        give_up = time.monotonic() + 240
        status = None
        while time.monotonic() < give_up:
            try:
                status = _ca_status(pca, ca_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status == "DELETED":
                return
            try:
                if status == "ACTIVE":
                    pca.update_certificate_authority(CertificateAuthorityArn=ca_arn, Status="DISABLED")
                elif status != "CREATING":
                    pca.delete_certificate_authority(
                        CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=7
                    )
            except ClientError as exc:
                # A status change still settling answers one of these; read again.
                if exc.response["Error"]["Code"] not in (
                    "InvalidStateException", "ConcurrentModificationException"
                ):
                    raise
            time.sleep(2)
        raise AssertionError(f"private CA did not reach DELETED in 240s; last status {status!r}")

    return retire


def _stand_up_root_ca(ctx, pca):
    """A general-purpose root CA, self-signed into ACTIVE. Returns its ARN."""
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-xsvc-chain-ca")},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="GENERAL_PURPOSE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_retire_ca(pca, ca_arn))

    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "PENDING_CERTIFICATE",
              budget_s=180, what="CA awaiting its certificate")
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn)["Csr"]
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_SELF_SIGNED_ROOT, Validity={"Type": "YEARS", "Value": 2},
    )["CertificateArn"]

    def root_pem():
        try:
            return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=root_arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return None
            raise

    pem = _wait_for(root_pem, bool, budget_s=120, what="self-signed root certificate")
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=ca_arn, Certificate=pem.encode())
    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "ACTIVE", budget_s=120, what="CA ACTIVE")
    return ca_arn


def _der(pem):
    return x509.load_pem_x509_certificate(pem.encode()).public_bytes(serialization.Encoding.DER)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ACM GetCertificate on a private certificate returns the leaf and a chain that is exactly the
    issuing CA's certificate and verifies the leaf; the CA's own ARN for that same certificate is
    refused by ACM, which accepts only its own certificate ARN.
    """
    acm = ctx.client("acm")
    pca = ctx.client("acm-pca")
    ca_arn = _stand_up_root_ca(ctx, pca)

    domain = f"{ctx.unique_name('sim2real-xsvc-chain')}.example.com".lower()
    cert_arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda: acm.delete_certificate(CertificateArn=cert_arn))
    described = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c["Status"] in ("ISSUED", "FAILED"), budget_s=240, what="ACM certificate settled",
    )
    assert described["Status"] == "ISSUED", (
        f"expected ISSUED, got {described['Status']!r} ({described.get('FailureReason')!r})"
    )

    got = acm.get_certificate(CertificateArn=cert_arn)
    leaf = x509.load_pem_x509_certificate(got["Certificate"].encode())
    chain = x509.load_pem_x509_certificates(got["CertificateChain"].encode())
    ca_pem = pca.get_certificate_authority_certificate(CertificateAuthorityArn=ca_arn)["Certificate"]
    assert [c.public_bytes(serialization.Encoding.DER) for c in chain] == [_der(ca_pem)], (
        f"expected the chain to be the issuing root CA alone, got {len(chain)} certificate(s) "
        f"with subjects {[c.subject.rfc4514_string() for c in chain]!r}"
    )
    chain[0].public_key().verify(
        leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), leaf.signature_hash_algorithm
    )
    assert leaf.issuer == chain[0].subject, f"leaf issuer {leaf.issuer!r} is not the chain's CA"
    assert format(leaf.serial_number, "x") == described["Serial"].replace(":", "").lstrip("0"), (
        f"GetCertificate's leaf serial {leaf.serial_number:x} differs from {described['Serial']!r}"
    )

    ca_form_arn = f"{ca_arn}/certificate/{described['Serial'].replace(':', '')}"
    code, message = _refusal(lambda: acm.get_certificate(CertificateArn=ca_form_arn))
    expected = (
        "ValidationException",
        "1 validation error detected: Value of the input at 'certificateArn' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: "
        "arn:[\\w+=/,.@-]+:acm:[\\w+=/,.@-]*:[0-9]+:[\\w+=,.@-]+(/[\\w+=,.@-]+)*",
    )
    assert (code, message) == expected, f"ACM given the CA-form ARN answered {code!r}: {message!r}"

    again = acm.get_certificate(CertificateArn=cert_arn)
    assert _der(again["Certificate"]) == leaf.public_bytes(serialization.Encoding.DER), (
        "after the refused read, ACM's own ARN no longer returns the same leaf"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
