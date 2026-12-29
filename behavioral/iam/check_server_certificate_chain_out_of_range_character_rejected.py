"""server-certificate-chain-out-of-range-character-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "server-certificate-chain-out-of-range-character-rejected"
GROUP = "server-certificates"
SERVICES = ["iam"]

# U+0100 is the first code point above the U+0020..U+00FF range the chain allows.
_OUT_OF_RANGE = "\u0100"


def _issue_pair(stem: str) -> tuple[str, str, str]:
    """A signing authority and a leaf it signs: (leaf PEM, leaf key PEM, authority PEM)."""
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    end = start + datetime.timedelta(days=20)
    authority_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    authority_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{stem} authority")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{stem}.example.com")])

    def build(subject, public_key, is_authority):
        builder = x509.CertificateBuilder().subject_name(subject).issuer_name(authority_name)
        builder = builder.public_key(public_key).serial_number(x509.random_serial_number())
        builder = builder.not_valid_before(start).not_valid_after(end)
        builder = builder.add_extension(
            x509.BasicConstraints(ca=is_authority, path_length=None), critical=True
        )
        return builder.sign(authority_key, hashes.SHA256())

    authority = build(authority_name, authority_key.public_key(), True)
    leaf = build(leaf_name, leaf_key.public_key(), False)
    leaf_key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    return (
        leaf.public_bytes(serialization.Encoding.PEM).decode(),
        leaf_key_pem,
        authority.public_bytes(serialization.Encoding.PEM).decode(),
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _drop_certificate(iam, name: str) -> None:
    try:
        iam.delete_server_certificate(ServerCertificateName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _read_back(iam, name: str, ctx) -> dict:
    """GetServerCertificate, waiting through NoSuchEntity while a fresh upload propagates."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    pause = 1.0
    for _ in range(10):
        try:
            return iam.get_server_certificate(ServerCertificateName=name)["ServerCertificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"server certificate {name!r} was never readable after its upload")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CertificateChain holding a character above U+00FF is refused with ValidationError and stores
    nothing, so the same name then accepts the chain without it and returns that chain on read.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-iam-chain-")
    leaf_pem, key_pem, chain_pem = _issue_pair(name)
    tagged = [{"Key": "sim2real", "Value": CHECK}]

    # Registered before the refused upload, so an unexpected acceptance is still removed.
    ctx.on_cleanup(lambda n=name: _drop_certificate(iam, n))
    code, message = _refusal(lambda: iam.upload_server_certificate(
        ServerCertificateName=name, CertificateBody=leaf_pem, PrivateKey=key_pem,
        CertificateChain=chain_pem + _OUT_OF_RANGE + "\n", Tags=tagged,
    ))
    assert (code, message) == ("ValidationError", (
        "The specified value for certificateChain is invalid. "
        "It must contain only printable ASCII characters."
    )), (
        f"a chain with U+0100 answered {code!r}: {message!r}"
    )

    missing = _refusal(lambda: iam.get_server_certificate(ServerCertificateName=name))
    assert missing == (
        "NoSuchEntity", f"The Server Certificate with name {name} cannot be found."
    ), f"after the refused upload the name read as {missing!r}, expected it absent"

    meta = iam.upload_server_certificate(
        ServerCertificateName=name, CertificateBody=leaf_pem, PrivateKey=key_pem,
        CertificateChain=chain_pem, Tags=tagged,
    )["ServerCertificateMetadata"]
    arn = meta["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:iam::{ctx.account}:server-certificate/{re.escape(name)}", arn
    ), f"the accepted upload returned Arn {arn!r}"

    stored = _read_back(iam, name, ctx)
    assert stored["ServerCertificateMetadata"]["Arn"] == arn, (
        f"the read returned Arn {stored['ServerCertificateMetadata'].get('Arn')!r}, upload {arn!r}"
    )
    assert stored.get("CertificateChain") == chain_pem.rstrip(), (
        f"the stored chain is {stored.get('CertificateChain')!r}, expected the uploaded authority"
    )
    assert stored["CertificateBody"] == leaf_pem.rstrip(), (
        f"the stored body is {stored['CertificateBody']!r}, expected the uploaded leaf"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
