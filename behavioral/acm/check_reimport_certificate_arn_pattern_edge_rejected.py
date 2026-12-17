"""reimport-certificate-arn-pattern-edge-rejected."""
from __future__ import annotations

import datetime
import os
import re

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = 'reimport-certificate-arn-pattern-edge-rejected'
GROUP = 'validation'
SERVICES = ['acm']

_ARN_PATTERN = r"arn:[\w+=/,.@-]+:acm:[\w+=/,.@-]*:[0-9]+:[\w+=,.@-]+(/[\w+=,.@-]+)*"


def _serial() -> int:
    """A 128-bit serial whose top byte is 0x10-0x7f, so its DER form has no sign padding."""
    raw = bytearray(os.urandom(16))
    raw[0] = 0x10 + raw[0] % 0x70
    return int.from_bytes(bytes(raw), "big")


def _self_signed(key, host: str, serial: int) -> bytes:
    """A PEM certificate for ``host`` signed by ``key`` itself, valid from yesterday for 30 days."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _colon_hex(serial: int) -> str:
    """The serial as ACM's DescribeCertificate prints it: lowercase hex octets joined by colons."""
    raw = serial.to_bytes((serial.bit_length() + 7) // 8, "big")
    return ":".join(f"{b:02x}" for b in raw)


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A reimport naming a CertificateArn whose account segment is not numeric is refused by the ARN
    pattern and leaves the stored certificate as it was; the same request naming the certificate's
    own ARN replaces its content in place.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_ImportCertificate.html
    Reference: https://docs.aws.amazon.com/acm/latest/userguide/import-reimport.html
    """
    acm = ctx.client("acm")
    label = ctx.unique_name("sim2real-behav-acm-")
    host = f"{label}.example.com"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    first_serial, second_serial = _serial(), _serial()
    first_pem = _self_signed(key, host, first_serial)
    second_pem = _self_signed(key, host, second_serial)

    arn = acm.import_certificate(
        Certificate=first_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": label}]
    )["CertificateArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException")
    )
    own_shape = (
        rf"^arn:[a-z-]+:acm:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        r"certificate/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    assert re.fullmatch(own_shape, arn), f"imported certificate ARN has an unexpected form: {arn!r}"

    broken_arn = arn.replace(f":{ctx.account}:", ":acct:", 1)
    assert broken_arn != arn and not re.fullmatch(_ARN_PATTERN, broken_arn), broken_arn
    code, message = _refusal(
        lambda: acm.import_certificate(
            CertificateArn=broken_arn, Certificate=second_pem, PrivateKey=key_pem
        )
    )
    assert code == "ValidationException", f"pattern-breaking CertificateArn gave {code!r}"
    expected = (
        "1 validation error detected: Value of the input at 'certificateArn' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_ARN_PATTERN}"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    held = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert held["Serial"] == _colon_hex(first_serial), (
        f"after the refused reimport the certificate holds serial {held['Serial']!r}, "
        f"expected the first import's {_colon_hex(first_serial)!r}"
    )

    reimported = acm.import_certificate(
        CertificateArn=arn, Certificate=second_pem, PrivateKey=key_pem
    )["CertificateArn"]
    assert reimported == arn, "a reimport into the certificate's own ARN returned a different ARN"

    replaced = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert replaced["Serial"] == _colon_hex(second_serial), (
        f"after the reimport the certificate holds serial {replaced['Serial']!r}, "
        f"expected the second certificate's {_colon_hex(second_serial)!r}"
    )
    assert replaced["Type"] == "IMPORTED", f"reimported certificate has Type {replaced['Type']!r}"
    assert replaced["DomainName"] == host, (
        f"reimported certificate names {replaced['DomainName']!r}, expected {host!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
