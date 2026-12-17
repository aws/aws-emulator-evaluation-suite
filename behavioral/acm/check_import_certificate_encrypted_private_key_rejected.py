"""import-certificate-encrypted-private-key-rejected."""
from __future__ import annotations

import datetime
import time
import secrets

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "import-certificate-encrypted-private-key-rejected"
GROUP = "import"
SERVICES = ["acm"]


def _issue(key, host: str) -> bytes:
    """A one-day self-signed certificate for ``host`` over ``key``, as PEM."""
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )


def _refused_with(fn) -> tuple[str, str]:
    """Run ``fn`` and return its error (code, message); succeeding raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_certificate(acm, arn: str):
    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _arns_for(acm, host: str, arn: str, budget_s: float = 90.0) -> list[str]:
    """Every listed P-256 certificate ARN for ``host``, read once ``arn`` is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = acm.get_paginator("list_certificates").paginate(
            Includes={"keyTypes": ["EC_prime256v1"]}
        )
        found = [s["CertificateArn"] for page in pages for s in page["CertificateSummaryList"]
                 if s["DomainName"] == host]
        if arn in found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"the unencrypted import was not listed within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ACM refuses a private key that is passphrase-encrypted PKCS#8 and stores nothing, and the
    same key unencrypted then imports the identical certificate, whose serial and body read back.
    """
    acm = ctx.client("acm")
    host = f"{ctx.unique_name('sim2real-behav-')}.example.com"
    key = ec.generate_private_key(ec.SECP256R1())
    cert_pem = _issue(key, host)
    serial = format(x509.load_pem_x509_certificate(cert_pem).serial_number, "x")
    locked = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(secrets.token_hex(16).encode()),
    )
    plain = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    tag = [{"Key": "sim2real", "Value": CHECK}]

    got = _refused_with(lambda: acm.import_certificate(Certificate=cert_pem, PrivateKey=locked,
                                                       Tags=tag))
    assert got == ("ValidationException", "Passed PEM was not a private key."), (
        f"importing with an encrypted private key was refused with {got!r}"
    )
    arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=plain, Tags=tag)["CertificateArn"]
    ctx.on_cleanup(_drop_certificate(acm, arn))
    detail = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    stored_serial = detail["Serial"].replace(":", "").lstrip("0")
    assert (detail["DomainName"], detail["Type"], stored_serial) == (host, "IMPORTED", serial), (
        f"the unencrypted import read back as "
        f"{(detail['DomainName'], detail['Type'], stored_serial)!r}, expected serial {serial!r}"
    )
    holders = _arns_for(acm, host, arn)
    assert holders == [arn], (
        f"{len(holders)} certificates hold the domain; only the unencrypted import should"
    )
    body = acm.get_certificate(CertificateArn=arn)["Certificate"]
    assert body.strip() == cert_pem.decode().strip(), (
        f"GetCertificate returned a different body: {body[:80]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
