"""import-certificate-private-key-over-length-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "import-certificate-private-key-over-length-rejected"
GROUP = "validation"
SERVICES = ["acm"]

# ImportCertificate's PrivateKey blob is bounded at 8192 bytes; PEM tolerates trailing newlines,
# so a real key is padded to the exact length on each side of the bound.
_KEY_LIMIT = 8192


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the import to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _self_signed(domain: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=3))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert, key_pem


def _arns_for(acm, domain: str) -> list[str]:
    pages = acm.get_paginator("list_certificates").paginate(
        Includes={"keyTypes": ["RSA_2048"]}, CertificateStatuses=["ISSUED"]
    )
    return [
        c["CertificateArn"]
        for page in pages
        for c in page["CertificateSummaryList"]
        if c["DomainName"] == domain
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportCertificate refuses a PrivateKey of 8193 bytes with a length ValidationException and
    stores nothing, while the same key at exactly 8192 bytes imports and reads back."""
    acm = ctx.client("acm")
    domain = f"{ctx.unique_name('sim2real-behav-acmkey-').lower()}.example.com"
    cert, key_pem = _self_signed(domain)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    assert len(key_pem) < _KEY_LIMIT, f"generated key is {len(key_pem)} bytes, not under the bound"
    at_limit = key_pem + b"\n" * (_KEY_LIMIT - len(key_pem))
    over_limit = at_limit + b"\n"
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    code, message = _error(
        lambda: acm.import_certificate(Certificate=cert_pem, PrivateKey=over_limit, Tags=tags_)
    )
    assert code == "ValidationException", f"an {len(over_limit)}-byte key was refused with {code!r}"
    assert message == (
        "1 validation error detected: Value at 'privateKey' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_KEY_LIMIT}"
    ), f"unexpected refusal message {message!r}"
    assert _arns_for(acm, domain) == [], "the refused import left a certificate for its domain"

    arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=at_limit, Tags=tags_)[
        "CertificateArn"
    ]
    ctx.on_cleanup(
        _teardown(lambda: acm.delete_certificate(CertificateArn=arn), "ResourceNotFoundException")
    )
    pattern = rf"^arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}$"
    assert re.match(pattern, arn), f"imported certificate ARN has an unexpected shape: {arn!r}"

    described = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert described["Type"] == "IMPORTED", f"Type is {described['Type']!r}"
    assert described["DomainName"] == domain, f"DomainName is {described['DomainName']!r}"
    assert int(described["Serial"].replace(":", ""), 16) == cert.serial_number, (
        f"Serial {described['Serial']!r} is not the imported certificate's"
    )

    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, left - 30 if left is not None else 60.0)
    listed = _arns_for(acm, domain)
    while listed != [arn] and time.monotonic() < deadline:
        time.sleep(2)
        listed = _arns_for(acm, domain)
    assert listed == [arn], f"the listing for the domain holds {len(listed)} certificate(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
