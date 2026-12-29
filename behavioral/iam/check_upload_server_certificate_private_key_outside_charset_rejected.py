"""upload-server-certificate-private-key-outside-charset-rejected."""

from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "upload-server-certificate-private-key-outside-charset-rejected"
GROUP = "server-certificates"
SERVICES = ["iam"]

# U+0100 is the first code point past the Latin-1 range; U+00E9 sits inside it.
_OUTSIDE = "\u0100"
_LATIN1 = "\u00e9"
_CHARSET_MSG = (
    "The specified value for privateKey is invalid. "
    "It must contain only printable ASCII characters."
)


def _self_signed(common_name: str) -> tuple[str, str]:
    """A fresh RSA key and a one-day certificate it signs, both as PEM text."""
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(signer.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=1))
        .sign(signer, hashes.SHA256())
    )
    key_text = signer.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii"), key_text


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _read_cert(ctx, iam, name: str) -> dict:
    """GetServerCertificate, retried while a fresh upload is not yet visible (NoSuchEntity)."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    pause = 1.0
    for _ in range(10):
        try:
            return iam.get_server_certificate(ServerCertificateName=name)["ServerCertificate"]
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchEntity" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"certificate {name!r} never became readable after its upload")


def _gone(ctx, iam, name: str) -> tuple[str, str]:
    """The refusal GetServerCertificate gives once a deleted certificate stops being readable."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        try:
            iam.get_server_certificate(ServerCertificateName=name)
        except ClientError as err:
            return err.response["Error"]["Code"], err.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"certificate {name!r} was still readable after its delete")
        time.sleep(2.0)


def _delete_if_present(iam, name: str):
    def undo() -> None:
        try:
            iam.delete_server_certificate(ServerCertificateName=name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A private key holding a character past U+00FF is refused by the PrivateKey pattern and
    stores nothing, while the same key without that character uploads and reads back.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_UploadServerCertificate.html
    """
    iam = ctx.client("iam")
    refused_name = ctx.unique_name("sim2real-behav-sc-bad-")
    stored_name = ctx.unique_name("sim2real-behav-sc-ok-")
    body, key_text = _self_signed("www.example.com")
    tagset = [{"Key": "sim2real", "Value": CHECK}]

    # Registered first: if the refused upload is wrongly accepted, its certificate is still removed.
    ctx.on_cleanup(_delete_if_present(iam, refused_name))
    got = _refusal(lambda: iam.upload_server_certificate(
        ServerCertificateName=refused_name, CertificateBody=body,
        PrivateKey=key_text + _OUTSIDE, Tags=tagset,
    ))
    assert got == ("ValidationError", _CHARSET_MSG), (
        f"a private key ending in U+0100 was refused with {got!r}, expected the charset refusal"
    )
    absent = _refusal(lambda: iam.get_server_certificate(ServerCertificateName=refused_name))
    assert absent == ("NoSuchEntity", f"The Server Certificate with name {refused_name} cannot be found."), (
        f"after the refused upload, reading its name gave {absent!r}"
    )

    latin_name = ctx.unique_name("sim2real-behav-sc-latin-")
    ctx.on_cleanup(_delete_if_present(iam, latin_name))
    latin = _refusal(lambda: iam.upload_server_certificate(
        ServerCertificateName=latin_name, CertificateBody=body,
        PrivateKey=key_text + _LATIN1, Tags=tagset,
    ))
    # U+00E9 passes the character check and is refused only by the key parser, which sends no message.
    assert latin == ("MalformedCertificate", None), (
        f"a private key ending in U+00E9 was refused with {latin!r}, expected a malformed-key refusal"
    )

    created = iam.upload_server_certificate(
        ServerCertificateName=stored_name, CertificateBody=body, PrivateKey=key_text, Tags=tagset,
    )
    ctx.on_cleanup(_delete_if_present(iam, stored_name))
    meta = created["ServerCertificateMetadata"]
    assert meta["ServerCertificateName"] == stored_name, (
        f"upload returned name {meta['ServerCertificateName']!r}, expected {stored_name!r}"
    )

    read = _read_cert(ctx, iam, stored_name)
    assert read["CertificateBody"].strip() == body.strip(), (
        f"stored certificate body differs from the uploaded one: {read['CertificateBody'][:80]!r}"
    )
    assert "PrivateKey" not in read, f"GetServerCertificate returned key material keys {sorted(read)!r}"
    assert read["ServerCertificateMetadata"]["ServerCertificateId"] == meta["ServerCertificateId"], (
        "GetServerCertificate returned a different certificate id than the upload"
    )

    iam.delete_server_certificate(ServerCertificateName=stored_name)
    gone = _gone(ctx, iam, stored_name)
    assert gone == ("NoSuchEntity", f"The Server Certificate with name {stored_name} cannot be found."), (
        f"after delete, reading the certificate gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
