"""certificate-delete-rejected-while-an-endpoint-uses-it."""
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

CHECK = "certificate-delete-rejected-while-an-endpoint-uses-it"
GROUP = "certificates"
SERVICES = ["dms"]

# An endpoint's delete runs in the background for a minute or two before it stops listing.
_ENDPOINT_GONE_WAIT_S = 600.0


def _ca_pem(cn: str) -> str:
    """A self-signed CA certificate the endpoint can name for verify-ca."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    begin = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(begin)
        .not_valid_after(begin + datetime.timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _masked(message: str, value: str, token: str) -> str:
    """The message with the run's own ``value`` replaced by ``token``; it must name it."""
    assert value in message, f"the message does not name the run's resource: {message!r}"
    return message.replace(value, token)


def _cert_ids(dms, arn: str) -> list[str]:
    found = dms.describe_certificates(Filters=[{"Name": "certificate-arn", "Values": [arn]}])
    return [c["CertificateIdentifier"] for c in found["Certificates"]]


def _wait_endpoint_gone(ctx, dms, arn: str) -> None:
    """Poll until the endpoint no longer describes, so nothing still holds the certificate."""
    deadline = time.monotonic() + min(_ENDPOINT_GONE_WAIT_S, max(60.0, ctx.time_left() - 30.0))
    while True:
        try:
            left = dms.describe_endpoints(Filters=[{"Name": "endpoint-arn", "Values": [arn]}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
                return
            raise
        status = [e.get("Status") for e in left["Endpoints"]]
        if not status:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still listed with status {status!r} after its delete")
        time.sleep(2)


def _delete_endpoint(ctx, dms, arn: str) -> None:
    try:
        dms.delete_endpoint(EndpointArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundFault":
            raise
    _wait_endpoint_gone(ctx, dms, arn)


def _delete_cert(dms, arn: str) -> None:
    try:
        dms.delete_certificate(CertificateArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A certificate an endpoint references cannot be deleted and stays listed; once the
    endpoint is gone the same delete succeeds, returns the certificate and it stops resolving.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DeleteCertificate.html
    Reference: https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Security.SSL.html
    """
    dms = ctx.client("dms")
    cert_id = ctx.unique_name("sim2real-cacert-")
    pem = _ca_pem(f"{cert_id}.example.net")
    cert = dms.import_certificate(
        CertificateIdentifier=cert_id,
        CertificatePem=pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Certificate"]
    cert_arn = cert["CertificateArn"]
    ctx.on_cleanup(lambda a=cert_arn: _delete_cert(dms, a))
    assert re.fullmatch(r"arn:aws[a-z-]*:dms:[a-z0-9-]+:\d{12}:cert:[A-Z0-9]+", cert_arn), (
        f"ImportCertificate returned an ARN of unexpected shape: {cert_arn!r}"
    )

    endpoint = dms.create_endpoint(
        EndpointIdentifier=ctx.unique_name("sim2real-sslsrc-"),
        EndpointType="source",
        EngineName="postgres",
        ServerName="orders-db.example.net",
        Port=5432,
        DatabaseName="orders",
        Username="reader",
        Password="placeholder-db-password-7",
        SslMode="verify-ca",
        CertificateArn=cert_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Endpoint"]
    ep_arn = endpoint["EndpointArn"]
    ctx.on_cleanup(lambda a=ep_arn: _delete_endpoint(ctx, dms, a))
    assert re.fullmatch(r"arn:aws[a-z-]*:dms:[a-z0-9-]+:\d{12}:endpoint:[A-Z0-9]+", ep_arn), (
        f"CreateEndpoint returned an ARN of unexpected shape: {ep_arn!r}"
    )
    assert endpoint.get("CertificateArn") == cert_arn, (
        "the endpoint does not reference the imported certificate"
    )
    assert endpoint.get("SslMode") == "verify-ca", f"endpoint SslMode {endpoint.get('SslMode')!r}"

    code, message = _error(lambda: dms.delete_certificate(CertificateArn=cert_arn))
    assert (code, _masked(message, cert_arn, "<certificate-arn>")) == (
        "InvalidResourceStateFault",
        "Certificate <certificate-arn> is being used for one or more endpoints.",
    ), f"deleting an in-use certificate gave {code!r}: {message!r}"
    assert _cert_ids(dms, cert_arn) == [cert_id], "the refused delete removed the certificate"

    _delete_endpoint(ctx, dms, ep_arn)

    deleted = dms.delete_certificate(CertificateArn=cert_arn)["Certificate"]
    assert deleted.get("CertificateArn") == cert_arn, "DeleteCertificate returned another ARN"
    assert deleted.get("CertificateIdentifier") == cert_id, (
        f"DeleteCertificate returned identifier {deleted.get('CertificateIdentifier')!r}"
    )
    assert deleted.get("CertificatePem") == pem, "DeleteCertificate did not return the PEM"

    got = _error(lambda: _cert_ids(dms, cert_arn))
    assert got == ("ResourceNotFoundFault", "No Certificates found matching provided filters"), (
        f"describing the deleted certificate gave {got!r}"
    )
    code, message = _error(lambda: dms.delete_certificate(CertificateArn=cert_arn))
    assert (code, _masked(message, cert_arn, "<certificate-arn>")) == (
        "ResourceNotFoundFault",
        "Certificate for <certificate-arn> not found.",
    ), f"a second delete gave {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
