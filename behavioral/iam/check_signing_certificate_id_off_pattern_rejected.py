"""signing-certificate-id-off-pattern-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = 'signing-certificate-id-off-pattern-rejected'
GROUP = 'signing-certificates'
SERVICES = ['iam']


def _self_signed_pem(common_name: str) -> str:
    """A fresh self-signed X.509 certificate, PEM text, valid from an hour ago for 30 days."""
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
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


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


def _cert_ids(iam, user: str) -> dict[str, str]:
    """CertificateId -> Status for every signing certificate the user holds."""
    certs = iam.list_signing_certificates(UserName=user)["Certificates"]
    return {c["CertificateId"]: c["Status"] for c in certs}


def _settled(read, done, *, attempts: int = 8):
    """The first ``read()`` result ``done`` accepts, polling with backoff; the last one otherwise."""
    value = read()
    for n in range(attempts):
        if done(value):
            break
        time.sleep(min(2 ** n, 8))
        value = read()
    return value


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSigningCertificate refuses a CertificateId with a character outside [\\w] and keeps
    the certificate; the same id with only word characters deletes it.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteSigningCertificate.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-sigid-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))

    body = _self_signed_pem(f"{user}.example.com")
    uploaded = iam.upload_signing_certificate(UserName=user, CertificateBody=body)["Certificate"]
    cert_id = uploaded["CertificateId"]
    ctx.on_cleanup(_teardown(
        lambda u=user, c=cert_id: iam.delete_signing_certificate(UserName=u, CertificateId=c),
        "NoSuchEntity",
    ))
    assert len(cert_id) >= 24 and cert_id.isalnum(), (
        f"the minted CertificateId is not a word-character id of at least 24: {len(cert_id)} chars"
    )

    # Same length, one word character swapped for a hyphen, which [\w] does not admit.
    off_pattern = cert_id[:-1] + "-"
    code, message = _refusal(
        lambda: iam.delete_signing_certificate(UserName=user, CertificateId=off_pattern)
    )
    assert code == "ValidationError", f"an off-pattern CertificateId was refused with {code!r}"
    expected = (
        "The specified value for certificateId is invalid. "
        "It must contain only alphanumeric characters."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    held = _settled(lambda: _cert_ids(iam, user), lambda v: cert_id in v)
    assert held == {cert_id: "Active"}, (
        f"after the refused delete the user holds {len(held)} certificate(s), statuses "
        f"{sorted(held.values())!r}; expected the one uploaded, still Active"
    )

    iam.delete_signing_certificate(UserName=user, CertificateId=cert_id)
    left = _settled(lambda: _cert_ids(iam, user), lambda v: not v)
    assert left == {}, f"the delete by the word-character id left {len(left)} certificate(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
