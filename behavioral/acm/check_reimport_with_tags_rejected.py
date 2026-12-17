"""reimport-with-tags-rejected."""
from __future__ import annotations

import datetime
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CHECK = "reimport-with-tags-rejected"
GROUP = "reimport-tag-rules"
SERVICES = ["acm"]


def _cert_for(key, host: str) -> bytes:
    """A fresh PEM self-signed certificate for ``host`` over ``key``."""
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=30))
        .not_valid_after(now + datetime.timedelta(days=20))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )


def _serial(pem) -> int:
    return x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem).serial_number


def _code_and_message(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {resp!r}")


def _tags_settled(acm, arn: str, want: dict) -> dict:
    """ListTagsForCertificate as a dict, polled until it equals ``want`` or a minute passes."""
    deadline = time.monotonic() + 60
    while True:
        tags_now = acm.list_tags_for_certificate(CertificateArn=arn)["Tags"]
        got = {t["Key"]: t.get("Value") for t in tags_now}
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _stored_serial(acm, arn: str, want: int) -> int:
    """GetCertificate's serial, polled until it equals ``want`` or a minute passes."""
    deadline = time.monotonic() + 60
    while True:
        got = _serial(acm.get_certificate(CertificateArn=arn)["Certificate"])
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags are applied only on the first import: a reimport carrying Tags is refused, keeps the
    stored certificate and its tags, and the same reimport without Tags succeeds.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_ImportCertificate.html
    """
    acm = ctx.client("acm")
    host = ctx.unique_name("sim2real-retag-").rstrip("-").lower() + ".example.com"
    key = ec.generate_private_key(ec.SECP256R1())
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    original = _cert_for(key, host)
    arn = acm.import_certificate(
        Certificate=original,
        PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "first"}],
    )["CertificateArn"]

    def _remove(a=arn):
        try:
            acm.delete_certificate(CertificateArn=a)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_remove)
    arn_form = (
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        r":certificate/[0-9a-f-]+"
    )
    assert re.fullmatch(arn_form, arn), (
        "the tagged import did not return an ACM certificate ARN of this account and Region"
    )

    expected_tags = {"sim2real": CHECK, "stage": "first"}
    first_tags = _tags_settled(acm, arn, expected_tags)
    assert first_tags == expected_tags, f"first import tags were {first_tags!r}"

    replacement = _cert_for(key, host)
    refusal = _code_and_message(
        lambda: acm.import_certificate(
            CertificateArn=arn,
            Certificate=replacement,
            PrivateKey=key_pem,
            Tags=[{"Key": "stage", "Value": "second"}],
        )
    )
    assert refusal == ("ValidationException", "Tagging is not permitted on re-import."), f"a reimport with Tags gave {refusal!r}"

    held = _stored_serial(acm, arn, _serial(original))
    assert held == _serial(original), "the refused reimport replaced the stored certificate"
    kept_tags = _tags_settled(acm, arn, expected_tags)
    assert kept_tags == expected_tags, f"the refused reimport changed the tags to {kept_tags!r}"

    acm.import_certificate(CertificateArn=arn, Certificate=replacement, PrivateKey=key_pem)
    now_serial = _stored_serial(acm, arn, _serial(replacement))
    assert now_serial == _serial(replacement), (
        "the reimport without Tags did not replace the stored certificate"
    )
    final_tags = _tags_settled(acm, arn, expected_tags)
    assert final_tags == expected_tags, (
        f"a reimport without Tags should keep the first import's tags; got {final_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
