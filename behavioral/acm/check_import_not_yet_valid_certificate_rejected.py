"""import-not-yet-valid-certificate-rejected."""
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

CHECK = "import-not-yet-valid-certificate-rejected"
GROUP = "import-validity-window"
SERVICES = ["acm"]


def _cert(key, host: str, starts: datetime.datetime) -> bytes:
    """A PEM self-signed certificate for ``host`` whose validity begins at ``starts``."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(starts)
        .not_valid_after(starts + datetime.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )


def _refusal_of(acm, fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; a stored certificate fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    if isinstance(resp, dict) and resp.get("CertificateArn"):
        acm.delete_certificate(CertificateArn=resp["CertificateArn"])
    raise AssertionError(f"the import was accepted: {resp!r}")


def _listed_domains(acm, stem: str) -> set:
    pages = acm.get_paginator("list_certificates").paginate()
    return {
        s["DomainName"]
        for page in pages
        for s in page["CertificateSummaryList"]
        if s.get("DomainName", "").endswith(stem)
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A certificate whose NotBefore lies in the future is refused at import and stores nothing,
    while the same certificate shape already inside its validity window imports.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/import-certificate-prerequisites.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-nbf-").rstrip("-").lower() + ".example.com"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    now = datetime.datetime.now(datetime.timezone.utc)

    current_host = "now." + stem
    current = _cert(key, current_host, now - datetime.timedelta(hours=2))
    arn = acm.import_certificate(
        Certificate=current, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]

    def _gone(a=arn):
        try:
            acm.delete_certificate(CertificateArn=a)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_gone)
    cert_arn_form = (
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        r":certificate/[0-9a-f-]+"
    )
    assert re.fullmatch(cert_arn_form, arn), (
        "the in-window import did not return an ACM certificate ARN of this account and Region"
    )
    status = acm.describe_certificate(CertificateArn=arn)["Certificate"]["Status"]
    assert status == "ISSUED", f"the in-window certificate imported with status {status!r}"

    later_host = "later." + stem
    later = _cert(key, later_host, now + datetime.timedelta(days=2))
    got = _refusal_of(
        acm,
        lambda: acm.import_certificate(
            Certificate=later, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
    )
    assert got == (
        "ValidationException",
        "The certificate is valid in the future. You can Import a certificate only during its"
        " validity period.",
    ), f"importing a future-dated certificate gave {got!r}"

    # An in-window import made after the refusal bounds the listing: once it shows, a stored
    # future-dated certificate would show too.
    after_host = "after." + stem
    after = _cert(key, after_host, now - datetime.timedelta(hours=2))
    after_arn = acm.import_certificate(
        Certificate=after, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]
    ctx.on_cleanup(lambda: _gone(after_arn))
    assert re.fullmatch(cert_arn_form, after_arn), (
        "the later in-window import did not return an ACM certificate ARN of this account"
    )
    assert after_arn != arn, "two separate imports returned the same certificate ARN"

    deadline = time.monotonic() + 90
    while True:
        seen = _listed_domains(acm, stem)
        if after_host in seen or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert after_host in seen, f"the later in-window import never listed; saw {sorted(seen)!r}"
    assert later_host not in seen, f"the refused certificate was stored anyway: {sorted(seen)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
