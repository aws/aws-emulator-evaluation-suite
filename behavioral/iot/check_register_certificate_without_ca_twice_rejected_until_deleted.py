"""register-certificate-without-ca-twice-rejected-until-deleted."""
from __future__ import annotations

import datetime
import hashlib
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "register-certificate-without-ca-twice-rejected-until-deleted"
GROUP = "certificates"
SERVICES = ["iot"]

_DUPLICATE = "The certificate is already provisioned or registered"


def _device_pem(label: str) -> tuple[str, bytes]:
    """PEM and DER of a new ECDSA P-256 certificate that signs itself."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Devices"),
        x509.NameAttribute(NameOID.COMMON_NAME, label),
    ])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3))
        .sign(key, hashes.SHA256())
    )
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            cert.public_bytes(serialization.Encoding.DER))


def _refused(fn) -> ClientError:
    """The ClientError fn() raises; returning normally is a failure that quotes the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was accepted instead of refused: {result!r}")


def _drop_cert(iot, cert_id: str) -> None:
    """Teardown: set INACTIVE if needed and delete; a missing certificate is already gone."""
    try:
        current = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]
        if current["status"] == "ACTIVE":
            iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _status(iot, cert_id: str) -> str:
    return iot.describe_certificate(certificateId=cert_id)["certificateDescription"]["status"]


def _register_when_free(ctx, iot, pem: str):
    """Register ``pem`` INACTIVE, retrying a bounded number of times while a deletion settles."""
    for attempt in range(8):
        try:
            return iot.register_certificate_without_ca(certificatePem=pem, status="INACTIVE")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
                raise
            if attempt == 7 or ctx.time_left() < 60:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable: the retry loop always returns or raises")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Registering a CA-less certificate already in the account is refused with its id and
    leaves the original's status as it was; once deleted, the identical request succeeds.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_RegisterCertificateWithoutCA.html
    """
    iot = ctx.client("iot")
    pem, der = _device_pem(ctx.unique_name("sim2real-dup-noca-"))
    digest = hashlib.sha256(der).hexdigest()

    first = iot.register_certificate_without_ca(certificatePem=pem, status="ACTIVE")
    cert_id = first["certificateId"]
    ctx.on_cleanup(lambda cid=cert_id: _drop_cert(iot, cid))
    assert cert_id == digest, "certificateId is not the SHA-256 of the certificate's DER bytes"
    arn = first["certificateArn"]
    assert arn == f"arn:aws:iot:{ctx.region}:{ctx.account}:cert/{digest}", (
        f"certificateArn is not arn:aws:iot:<region>:<account>:cert/<id> (length {len(arn)})"
    )
    assert _status(iot, cert_id) == "ACTIVE", "the first registration did not read back ACTIVE"

    exc = _refused(lambda: iot.register_certificate_without_ca(certificatePem=pem,
                                                               status="INACTIVE"))
    err = exc.response["Error"]
    got = (err["Code"], err.get("Message", ""))
    assert got == ("ResourceAlreadyExistsException", _DUPLICATE), (
        f"second registration of the same certificate: {got!r}"
    )
    assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 409, (
        f"duplicate registration HTTP status {exc.response['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert exc.response.get("resourceId") == cert_id, (
        "the refusal's resourceId does not name the certificate already registered"
    )
    assert exc.response.get("resourceArn") == arn, (
        "the refusal's resourceArn does not name the certificate already registered"
    )
    after = _status(iot, cert_id)
    assert after == "ACTIVE", f"the refused INACTIVE registration changed the status to {after!r}"

    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id)

    again = _register_when_free(ctx, iot, pem)
    assert again["certificateId"] == cert_id, (
        "re-registering the deleted certificate returned a different certificateId"
    )
    assert again["certificateArn"] == arn, (
        "re-registering the deleted certificate returned a different certificateArn"
    )
    status = _status(iot, cert_id)
    assert status == "INACTIVE", f"the re-registered certificate reads {status!r}, not INACTIVE"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
