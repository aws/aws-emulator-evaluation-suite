"""reimport-dropping-server-auth-eku-rejected."""
from __future__ import annotations

import datetime
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CHECK = "reimport-dropping-server-auth-eku-rejected"
GROUP = "reimport-extension-rules"
SERVICES = ["acm"]

_SERVER = ExtendedKeyUsageOID.SERVER_AUTH
_CLIENT = ExtendedKeyUsageOID.CLIENT_AUTH


def _self_signed(key, host: str, usages: list) -> bytes:
    """A PEM self-signed leaf for ``host`` carrying exactly the given extended key usages."""
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=60))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage(usages), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _serial_of(pem: str | bytes) -> int:
    data = pem.encode() if isinstance(pem, str) else pem
    return x509.load_pem_x509_certificate(data).serial_number


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the reimport was expected to be refused but returned {result!r}")


def _eku_names(acm, arn: str, want_serial: int) -> list:
    """The ExtendedKeyUsages names DescribeCertificate reports once it shows ``want_serial``."""
    deadline = time.monotonic() + 60
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        served = _serial_of(acm.get_certificate(CertificateArn=arn)["Certificate"])
        if served == want_serial:
            return sorted(e["Name"] for e in cert["ExtendedKeyUsages"])
        if time.monotonic() > deadline:
            raise AssertionError(f"GetCertificate still serves serial {served:x}, not {want_serial:x}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A reimport may drop the client-authentication EKU but not the server-authentication EKU:
    dropping serverAuth is refused and leaves the stored certificate as it was.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/import-certificate-prerequisites.html
    """
    acm = ctx.client("acm")
    host = ctx.unique_name("sim2real-eku-").rstrip("-").lower() + ".example.com"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    both = _self_signed(key, host, [_SERVER, _CLIENT])
    arn = acm.import_certificate(
        Certificate=both, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]

    def _delete(a=arn):
        try:
            acm.delete_certificate(CertificateArn=a)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete)
    arn_form = (
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        r":certificate/[0-9a-f-]+"
    )
    assert re.fullmatch(arn_form, arn), (
        "the first import did not return an ACM certificate ARN of this account and Region"
    )

    first = _eku_names(acm, arn, _serial_of(both))
    assert first == ["TLS_WEB_CLIENT_AUTHENTICATION", "TLS_WEB_SERVER_AUTHENTICATION"], (
        f"the first import should report both EKUs; got {first!r}"
    )

    # The broken input: a certificate that keeps clientAuth but drops serverAuth.
    client_only = _self_signed(key, host, [_CLIENT])
    got = _refusal(
        lambda: acm.import_certificate(CertificateArn=arn, Certificate=client_only, PrivateKey=key_pem)
    )
    assert got == (
        "ValidationException",
        "New certificate is missing one or more Extended Key Usages supported by the currently"
        " imported certificate",
    ), f"dropping serverAuth gave {got!r}"

    after = _eku_names(acm, arn, _serial_of(both))
    assert after == first, f"a refused reimport changed the stored EKUs to {after!r}"

    # The legal neighbour: dropping only clientAuth is the documented exception.
    server_only = _self_signed(key, host, [_SERVER])
    acm.import_certificate(CertificateArn=arn, Certificate=server_only, PrivateKey=key_pem)
    final = _eku_names(acm, arn, _serial_of(server_only))
    assert final == ["TLS_WEB_SERVER_AUTHENTICATION"], (
        f"after dropping clientAuth the certificate should report only server auth; got {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
