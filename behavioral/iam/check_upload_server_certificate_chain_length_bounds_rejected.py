"""upload-server-certificate-chain-length-bounds-rejected."""
from __future__ import annotations

import datetime

from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = 'upload-server-certificate-chain-length-bounds-rejected'
GROUP = 'validation'
SERVICES = ['iam']

_CHAIN_MAX = 2097152


def _self_signed(common_name: str) -> tuple[str, str]:
    """A fresh RSA key and a one-day self-signed certificate for it, both PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key_pem


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with, a message AWS leaves out read as empty.

    An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the upload succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UploadServerCertificate refuses an empty CertificateChain and one of 2097153 characters
    with ValidationError; at exactly 2097152 the chain passes validation and is refused as
    malformed, and the same certificate without a chain uploads and reads back chainless.
    """
    iam = ctx.client("iam")
    # Empty values never leave a validating client; this one sends them as written.
    raw = ctx.client("iam", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-chain-")
    body, key = _self_signed(name)

    def upload(client, chain: str):
        return client.upload_server_certificate(
            ServerCertificateName=name,
            CertificateBody=body,
            PrivateKey=key,
            CertificateChain=chain,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    ctx.on_cleanup(_teardown(lambda: iam.delete_server_certificate(ServerCertificateName=name),
                             "NoSuchEntity"))

    got = _refusal(lambda: upload(raw, ""))
    assert got == (
        "ValidationError",
        "The specified value for certificateChain is invalid. "
        "It must contain only printable ASCII characters.",
    ), f"an empty chain was refused with {got!r}"

    got = _refusal(lambda: upload(iam, "A" * (_CHAIN_MAX + 1)))
    assert got == (
        "ValidationError",
        "1 validation error detected: Value at 'certificateChain' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_CHAIN_MAX}",
    ), f"a {_CHAIN_MAX + 1}-character chain was refused with {got!r}"

    got = _refusal(lambda: upload(iam, "A" * _CHAIN_MAX))
    # AWS answers this refusal without a message element.
    assert got == ("MalformedCertificate", ""), (
        f"a {_CHAIN_MAX}-character chain that is not PEM was refused with {got!r}"
    )

    code, _ = _refusal(lambda: iam.get_server_certificate(ServerCertificateName=name))
    assert code == "NoSuchEntity", f"after three refusals the certificate read gave {code!r}"

    meta = iam.upload_server_certificate(
        ServerCertificateName=name,
        CertificateBody=body,
        PrivateKey=key,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ServerCertificateMetadata"]
    assert meta["ServerCertificateName"] == name, f"upload answered {meta['ServerCertificateName']!r}"

    stored = iam.get_server_certificate(ServerCertificateName=name)["ServerCertificate"]
    assert stored["CertificateBody"].strip() == body.strip(), "the stored body differs from the upload"
    assert "CertificateChain" not in stored, (
        f"a certificate uploaded without a chain reads back keys {sorted(stored)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
