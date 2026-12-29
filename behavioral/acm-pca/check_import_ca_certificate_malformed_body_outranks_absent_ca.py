"""import-ca-certificate-malformed-body-outranks-absent-ca."""
from __future__ import annotations

import base64
import datetime
import hashlib
import textwrap
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "import-ca-certificate-malformed-body-outranks-absent-ca"
GROUP = "precedence"
SERVICES = ["acm-pca"]


def _armoured_noise(seed: str) -> bytes:
    """PEM armour around base64 of bytes that are not DER: it passes framing, never parsing."""
    noise = b"".join(hashlib.sha256(f"{seed}:{i}".encode()).digest() for i in range(12))
    body = "\n".join(textwrap.wrap(base64.b64encode(noise).decode(), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n".encode()


def _real_root(label: str) -> bytes:
    """A parseable self-signed root certificate, for the restored-body leg."""
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    when = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(who)
        .issuer_name(who)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(when - datetime.timedelta(minutes=3))
        .not_valid_after(when + datetime.timedelta(days=14))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _code_and_message(fn) -> tuple[str, str]:
    """What ``fn`` was refused with; it raises AssertionError if the call went through."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused and returned {resp!r}")


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportCertificateAuthorityCertificate parses the certificate before it looks the CA up:
    well-framed bytes that are no certificate, sent to an ARN no CA holds, are malformed.

    The refusal that loses is ResourceNotFoundException for the absent authority.
    """
    pca = ctx.client("acm-pca")
    ca_arn = f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"
    noise = _armoured_noise(ctx.unique_name("sim2real-pca-noise-"))

    got = _code_and_message(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=noise))
    assert got == ("MalformedCertificateException", "Malformed certificate."), (
        f"an unparseable certificate for an absent CA must be refused as malformed, got {got!r}"
    )

    chained = _code_and_message(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=noise, CertificateChain=noise))
    assert chained == got, f"adding an unparseable chain changed the refusal to {chained!r}"

    # Restore the body: the same ARN now gets the refusal that lost.
    real = _real_root(ctx.unique_name("sim2real-pca-real-")[:60])
    restored = _code_and_message(lambda: pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=real))
    assert restored == ("ResourceNotFoundException", "Could not find specified CA"), (
        f"a parseable certificate for the absent CA must be refused for the CA, got {restored!r}"
    )

    desc = _code_and_message(lambda: pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn))
    assert desc == ("ResourceNotFoundException", "Could not find specified CA"), (
        f"the CA ARN must still name no authority, got {desc!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
