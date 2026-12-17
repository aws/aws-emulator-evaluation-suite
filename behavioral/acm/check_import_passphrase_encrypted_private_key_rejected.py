"""import-passphrase-encrypted-private-key-rejected."""
from __future__ import annotations

import datetime
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

CHECK = "import-passphrase-encrypted-private-key-rejected"
GROUP = "import-key-format"
SERVICES = ["acm"]


def _issue(key, host: str) -> bytes:
    """A PEM self-signed certificate for ``host`` over ``key``, valid from an hour ago."""
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )


def _refused_with(acm, fn) -> tuple[str, str]:
    """(code, message) of ``fn``'s refusal; an accepted import fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    if isinstance(resp, dict) and resp.get("CertificateArn"):
        acm.delete_certificate(CertificateArn=resp["CertificateArn"])
    raise AssertionError(f"the import was accepted: {resp!r}")


def _domains_under(acm, stem: str) -> set:
    found = set()
    for page in acm.get_paginator("list_certificates").paginate():
        for summary in page["CertificateSummaryList"]:
            if summary.get("DomainName", "").endswith(stem):
                found.add(summary["DomainName"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A passphrase-encrypted PKCS#8 private key is refused at import and nothing is stored, while
    the same key unencrypted imports with its certificate.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/import-certificate-prerequisites.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-enckey-").rstrip("-").lower() + ".example.com"

    sealed_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sealed_host = "sealed." + stem
    sealed_cert = _issue(sealed_key, sealed_host)
    sealed_pem = sealed_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"example-passphrase"),
    )

    got = _refused_with(
        acm,
        lambda: acm.import_certificate(
            Certificate=sealed_cert, PrivateKey=sealed_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
    )
    assert got == ("ValidationException", "Passed PEM was not a private key."), f"importing an encrypted key gave {got!r}"

    plain_pem = sealed_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    arn = acm.import_certificate(
        Certificate=sealed_cert, PrivateKey=plain_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]

    def _drop(a=arn):
        try:
            acm.delete_certificate(CertificateArn=a)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    arn_form = (
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        r":certificate/[0-9a-f-]+"
    )
    assert re.fullmatch(arn_form, arn), (
        "the unencrypted-key import did not return an ACM certificate ARN of this account"
    )

    stored = acm.get_certificate(CertificateArn=arn)["Certificate"]
    assert x509.load_pem_x509_certificate(stored.encode()) == x509.load_pem_x509_certificate(
        sealed_cert
    ), "the unencrypted import stored a different certificate"

    # Exactly one certificate exists for the host: the refused attempt stored nothing.
    deadline = time.monotonic() + 90
    while True:
        seen = _domains_under(acm, stem)
        if sealed_host in seen or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == {sealed_host}, f"expected one listed domain {sealed_host!r}; saw {sorted(seen)!r}"
    count = sum(
        1
        for page in acm.get_paginator("list_certificates").paginate()
        for s in page["CertificateSummaryList"]
        if s.get("DomainName") == sealed_host
    )
    assert count == 1, f"{count} certificates are stored for the host; only the plain import should be"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
