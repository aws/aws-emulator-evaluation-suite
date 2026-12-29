"""server-certificate-body-outside-latin1-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = 'server-certificate-body-outside-latin1-rejected'
GROUP = 'server-certificates'
SERVICES = ['iam']


def _key_and_cert(common_name: str) -> tuple[str, str]:
    """(unencrypted PKCS#8 key PEM, self-signed certificate PEM), valid for 30 days from an hour ago."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return key_pem, cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _read_back(iam, name: str, *, attempts: int = 8) -> dict:
    """GetServerCertificate for ``name``, retrying only NoSuchEntity while a new upload settles."""
    for n in range(attempts):
        try:
            return iam.get_server_certificate(ServerCertificateName=name)["ServerCertificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or n == attempts - 1:
                raise
        time.sleep(min(2 ** n, 8))
    raise AssertionError("unreachable")


def _with_line(pem: str, text: str) -> str:
    """The PEM with ``text`` as an extra line right after its BEGIN line."""
    first, rest = pem.split("\n", 1)
    return f"{first}\n{text}\n{rest}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UploadServerCertificate refuses a CertificateBody holding a character past U+00FF and
    stores nothing; U+00FF itself passes the pattern and reaches certificate parsing.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_UploadServerCertificate.html
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-srvbody-")
    key_pem, cert_pem = _key_and_cert(f"{name}.example.com")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    # Registered before any upload, so an upload that wrongly succeeds is still deleted.
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_server_certificate(ServerCertificateName=n), "NoSuchEntity"
    ))

    past_latin1 = _with_line(cert_pem, "Ā")
    code, message = _refusal(lambda: iam.upload_server_certificate(
        ServerCertificateName=name, CertificateBody=past_latin1, PrivateKey=key_pem, Tags=tag,
    ))
    assert code == "ValidationError", f"a body with U+0100 was refused with {code!r}"
    expected = (
        "The specified value for certificateBody is invalid. "
        "It must contain only printable ASCII characters."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    code, _ = _refusal(lambda: iam.get_server_certificate(ServerCertificateName=name))
    assert code == "NoSuchEntity", f"after the refused upload, reading the name gave {code!r}"

    at_latin1_end = _with_line(cert_pem, "ÿ")
    code, message = _refusal(lambda: iam.upload_server_certificate(
        ServerCertificateName=name, CertificateBody=at_latin1_end, PrivateKey=key_pem, Tags=tag,
    ))
    assert code == "MalformedCertificate", (
        f"a body with U+00FF, inside the pattern, was refused with {code!r}: {message!r}"
    )
    malformed = "Unable to parse certificate. Please ensure the certificate is in PEM format."
    assert message == malformed, f"the parse refusal said {message!r}, expected {malformed!r}"

    meta = iam.upload_server_certificate(
        ServerCertificateName=name, CertificateBody=cert_pem, PrivateKey=key_pem, Tags=tag,
    )["ServerCertificateMetadata"]
    assert meta["ServerCertificateName"] == name, (
        f"upload echoed name {meta['ServerCertificateName']!r}, expected {name!r}"
    )

    stored = _read_back(iam, name)
    assert stored["CertificateBody"].strip() == cert_pem.strip(), (
        "the stored CertificateBody differs from the PEM uploaded: "
        f"{len(stored['CertificateBody'])} chars stored, {len(cert_pem)} sent"
    )
    assert "PrivateKey" not in stored, "GetServerCertificate returned the private key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
