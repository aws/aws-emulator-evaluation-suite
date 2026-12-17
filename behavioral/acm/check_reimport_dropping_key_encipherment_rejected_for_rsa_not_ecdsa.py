"""reimport-dropping-key-encipherment-rejected-for-rsa-not-ecdsa."""
from __future__ import annotations

import datetime
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

CHECK = "reimport-dropping-key-encipherment-rejected-for-rsa-not-ecdsa"
GROUP = "reimport-extension-rules"
SERVICES = ["acm"]


def _key_usage(encipherment: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=encipherment,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


def _leaf(key, host: str, encipherment: bool) -> bytes:
    """A PEM self-signed leaf for ``host`` whose KeyUsage holds digitalSignature and, optionally,
    keyEncipherment."""
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=45))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(_key_usage(encipherment), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _pkcs8(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _serial(pem) -> int:
    return x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem).serial_number


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the reimport was accepted: {out!r}")


def _usages_at(acm, arn: str, serial: int) -> list:
    """Sorted KeyUsages names once GetCertificate serves the certificate with ``serial``."""
    deadline = time.monotonic() + 60
    while True:
        served = _serial(acm.get_certificate(CertificateArn=arn)["Certificate"])
        if served == serial:
            desc = acm.describe_certificate(CertificateArn=arn)["Certificate"]
            return sorted(u["Name"] for u in desc["KeyUsages"])
        if time.monotonic() > deadline:
            raise AssertionError(f"stored serial stayed {served:x}; expected {serial:x}")
        time.sleep(2)


def _import(ctx, acm, cert: bytes, key_pem: bytes) -> str:
    arn = acm.import_certificate(
        Certificate=cert, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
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
        "the import did not return an ACM certificate ARN of this account and Region"
    )
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Reimporting an RSA certificate without the keyEncipherment key usage it had is refused and
    keeps the stored certificate, while an ECDSA certificate may drop keyEncipherment on reimport.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/import-certificate-prerequisites.html
    """
    acm = ctx.client("acm")
    stem = ctx.unique_name("sim2real-ku-").rstrip("-").lower()
    both = ["DIGITAL_SIGNATURE", "KEY_ENCIPHERMENT"]

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_host = f"rsa.{stem}.example.com"
    rsa_first = _leaf(rsa_key, rsa_host, encipherment=True)
    rsa_arn = _import(ctx, acm, rsa_first, _pkcs8(rsa_key))
    got = _usages_at(acm, rsa_arn, _serial(rsa_first))
    assert got == both, f"the RSA import should report {both!r}; got {got!r}"

    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_host = f"ec.{stem}.example.com"
    ec_first = _leaf(ec_key, ec_host, encipherment=True)
    ec_arn = _import(ctx, acm, ec_first, _pkcs8(ec_key))
    assert ec_arn != rsa_arn, "the RSA and ECDSA imports returned the same certificate ARN"
    got = _usages_at(acm, ec_arn, _serial(ec_first))
    assert got == both, f"the ECDSA import should report {both!r}; got {got!r}"

    rsa_narrow = _leaf(rsa_key, rsa_host, encipherment=False)
    refusal = _refused(
        lambda: acm.import_certificate(
            CertificateArn=rsa_arn, Certificate=rsa_narrow, PrivateKey=_pkcs8(rsa_key)
        )
    )
    assert refusal == (
        "ValidationException",
        "New certificate is missing one or more Key Usages supported by the currently imported"
        " certificate",
    ), (
        f"dropping keyEncipherment from the RSA certificate gave {refusal!r}"
    )
    kept = _usages_at(acm, rsa_arn, _serial(rsa_first))
    assert kept == both, f"the refused reimport changed the RSA key usages to {kept!r}"

    ec_narrow = _leaf(ec_key, ec_host, encipherment=False)
    acm.import_certificate(CertificateArn=ec_arn, Certificate=ec_narrow, PrivateKey=_pkcs8(ec_key))
    narrowed = _usages_at(acm, ec_arn, _serial(ec_narrow))
    assert narrowed == ["DIGITAL_SIGNATURE"], (
        f"the ECDSA reimport should leave only DIGITAL_SIGNATURE; got {narrowed!r}"
    )

    # The RSA certificate still accepts a reimport that keeps both usages.
    rsa_same = _leaf(rsa_key, rsa_host, encipherment=True)
    acm.import_certificate(CertificateArn=rsa_arn, Certificate=rsa_same, PrivateKey=_pkcs8(rsa_key))
    renewed = _usages_at(acm, rsa_arn, _serial(rsa_same))
    assert renewed == both, f"a reimport keeping both usages should report {both!r}; got {renewed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
