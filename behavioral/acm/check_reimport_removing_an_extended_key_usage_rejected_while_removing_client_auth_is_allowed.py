"""reimport-removing-an-extended-key-usage-rejected-while-removing-client-auth-is-allowed."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reimport-removing-an-extended-key-usage-rejected-while-removing-client-auth-is-allowed"
GROUP = "reimport-constraints"
SERVICES = ["acm"]

_SERVER = "TLS_WEB_SERVER_AUTHENTICATION"
_CLIENT = "TLS_WEB_CLIENT_AUTHENTICATION"
_EMAIL = "EMAIL_PROTECTION"
_REFUSAL = (
    "New certificate is missing one or more Extended Key Usages supported by the currently imported"
    " certificate"
)


def _self_signed(key, domain, usages, serial):
    """A PEM self-signed leaf for ``domain`` over ``key`` carrying exactly the ``usages`` EKU OIDs."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage(list(usages)), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _serial_int(text):
    """ACM writes a serial as colon-separated hex octets."""
    return int(text.replace(":", ""), 16)


def _error(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the reimport to be refused, but it succeeded: {result!r}")


def _until_serial(acm, arn, serial, *, budget_s=60.0):
    """DescribeCertificate once it reports ``serial``; raise with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        if _serial_int(cert["Serial"]) == serial:
            return cert
        if time.monotonic() >= deadline:
            raise AssertionError(f"serial never became {serial:x} within {budget_s}s; last {cert!r}")
        time.sleep(2)


def _usages(cert):
    return sorted(u["Name"] for u in cert.get("ExtendedKeyUsages") or [])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A reimport whose certificate drops an Extended Key Usage the stored one has is refused with
    ValidationException and leaves the stored certificate as it was, while dropping only Client
    Authentication is the documented exception and reimports onto the same ARN.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/import-reimport.html
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID as Eku

    acm = ctx.client("acm")
    domain = ctx.unique_name("sim2real-eku-").lower().rstrip("-") + ".example.com"
    key = ec.generate_private_key(ec.SECP256R1())
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    first = _self_signed(key, domain, [Eku.SERVER_AUTH, Eku.EMAIL_PROTECTION, Eku.CLIENT_AUTH], 0x5101)
    arn = acm.import_certificate(
        Certificate=first, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]
    ctx.on_cleanup(lambda: acm.delete_certificate(CertificateArn=arn))
    shape = rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), (
        f"ImportCertificate returned {arn!r}, not a certificate ARN of this account and Region"
    )
    stored = _until_serial(acm, arn, 0x5101)
    assert _usages(stored) == sorted([_SERVER, _EMAIL, _CLIENT]), (
        f"the first import reports Extended Key Usages {_usages(stored)!r}"
    )

    dropped_email = _self_signed(key, domain, [Eku.SERVER_AUTH, Eku.CLIENT_AUTH], 0x5102)
    got = _error(
        lambda: acm.import_certificate(CertificateArn=arn, Certificate=dropped_email, PrivateKey=key_pem)
    )
    assert got == ("ValidationException", _REFUSAL), (
        f"a reimport that drops E-mail Protection answered {got!r}"
    )
    after = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert _serial_int(after["Serial"]) == 0x5101 and _usages(after) == _usages(stored), (
        f"the refused reimport changed the stored certificate: serial {after['Serial']!r}, "
        f"usages {_usages(after)!r}"
    )

    dropped_client = _self_signed(key, domain, [Eku.SERVER_AUTH, Eku.EMAIL_PROTECTION], 0x5103)
    again = acm.import_certificate(CertificateArn=arn, Certificate=dropped_client, PrivateKey=key_pem)
    assert again["CertificateArn"] == arn, (
        f"the reimport that drops only Client Authentication returned {again['CertificateArn']!r}"
    )
    replaced = _until_serial(acm, arn, 0x5103)
    assert _usages(replaced) == sorted([_SERVER, _EMAIL]), (
        f"after dropping Client Authentication the certificate reports {_usages(replaced)!r}"
    )
    body = acm.get_certificate(CertificateArn=arn)["Certificate"].encode("ascii")
    assert body.strip() == dropped_client.strip(), (
        "GetCertificate does not return the certificate of the accepted reimport"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
