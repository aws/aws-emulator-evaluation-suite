"""import-certificate-secp256k1-key-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "import-certificate-secp256k1-key-rejected"
GROUP = "import"
SERVICES = ["acm"]


def _self_signed(key, host: str, algorithm) -> tuple[bytes, bytes]:
    """A one-day self-signed certificate for ``host`` and its unencrypted PKCS#8 key, as PEM."""
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, algorithm)
    )
    pem_key = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert.public_bytes(serialization.Encoding.PEM), pem_key


def _refused_import(ctx, acm, **kwargs) -> tuple[str, str]:
    """The (code, message) the import is refused with; an accepted import is queued for deletion
    and raises."""
    try:
        got = acm.import_certificate(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_forget(acm, got["CertificateArn"]))
    raise AssertionError("expected the import to be refused, but it returned a certificate ARN")


def _forget(acm, arn: str):
    def undo() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ACM refuses to import a certificate whose key is on the secp256k1 curve, while the same
    certificate on a P-256 key imports and reads back as EC-prime256v1.
    """
    acm = ctx.client("acm")
    label = ctx.unique_name("sim2real-behav-")
    good_host = f"{label}-p256.example.com"
    bad_host = f"{label}-k256.example.com"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    good_cert, good_key = _self_signed(ec.generate_private_key(ec.SECP256R1()), good_host,
                                       hashes.SHA256())
    arn = acm.import_certificate(Certificate=good_cert, PrivateKey=good_key,
                                 Tags=tag)["CertificateArn"]
    ctx.on_cleanup(_forget(acm, arn))
    detail = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    seen = (detail["Type"], detail["Status"], detail["KeyAlgorithm"], detail["DomainName"])
    assert seen == ("IMPORTED", "ISSUED", "EC-prime256v1", good_host), (
        f"the P-256 control read back as {seen!r}"
    )

    bad_cert, bad_key = _self_signed(ec.generate_private_key(ec.SECP256K1()), bad_host, hashes.SHA256())
    got = _refused_import(ctx, acm, Certificate=bad_cert, PrivateKey=bad_key, Tags=tag)
    assert got == ("ValidationException", "ACM does not support this key type."), (
        f"importing a secp256k1 certificate was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
