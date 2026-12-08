"""edge-domain-name-rejects-certificate-outside-us-east-1."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "edge-domain-name-rejects-certificate-outside-us-east-1"
GROUP = "custom-domain"
SERVICES = ["acm", "apigateway"]

_TAG = {"sim2real": CHECK}
_TAG_LIST = [{"Key": "sim2real", "Value": CHECK}]
_BUSY = ("TooManyRequestsException",)
# An edge-optimized name is served through CloudFront, which reads certificates in us-east-1 only.
_EDGE_CERT_REGION = "us-east-1"


def _teardown(undo, *not_found):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _patient(fn, *, attempts=10, pause_s=5.0):
    """fn() retried only while API Gateway answers TooManyRequestsException, bounded."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _BUSY or attempt == attempts - 1:
                raise
            time.sleep(pause_s * (attempt + 1))
    raise AssertionError("unreachable")


def _certificate_for(name, *more):
    """A self-signed RSA-2048 certificate and key for ``name`` and ``more``, as PEM bytes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in (name, *more)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _release_certificate(acm, arn):
    """Delete the certificate once the deleted domain no longer holds it; raises past the bound."""
    deadline = time.monotonic() + 900
    backoff = 1.0
    while True:
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() >= deadline:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 10)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomainName refuses an EDGE domain whose certificateArn lives outside us-east-1 with
    400 BadRequestException naming the ARN, creates no domain, and accepts the same certificate
    as a REGIONAL domain's regionalCertificateArn.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-edge-optimized-custom-domain-name.html
    """
    apigw, acm = ctx.client("apigateway"), ctx.client("acm")
    # The certificate's region must differ from us-east-1, whatever region the run uses.
    cert_region = ctx.region if ctx.region != _EDGE_CERT_REGION else "us-west-2"
    acm_cert = acm if cert_region == ctx.region else ctx.client("acm", region=cert_region)
    edge_domain = ctx.unique_name("sim2real-edge-") + ".example.com"
    regional_domain = ctx.unique_name("sim2real-reg-") + ".example.com"

    cert_pem, key_pem = _certificate_for(edge_domain, regional_domain)
    cert_arn = acm_cert.import_certificate(Certificate=cert_pem, PrivateKey=key_pem,
                                           Tags=_TAG_LIST)["CertificateArn"]
    ctx.on_cleanup(lambda: _release_certificate(acm_cert, cert_arn))
    ctx.on_cleanup(_teardown(
        lambda: _patient(lambda: apigw.delete_domain_name(domainName=edge_domain)),
        "NotFoundException",
    ))

    try:
        _patient(lambda: apigw.create_domain_name(
            domainName=edge_domain, certificateArn=cert_arn,
            endpointConfiguration={"types": ["EDGE"]}, tags=_TAG,
        ))
        refused = None
    except ClientError as exc:
        refused = (exc.response["ResponseMetadata"]["HTTPStatusCode"],
                   exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    want = (400, "BadRequestException",
            f"Invalid certificate ARN: {cert_arn}. Certificate must be in '{_EDGE_CERT_REGION}'.")
    assert refused == want, f"an EDGE domain with a {cert_region} certificate got {refused!r}"

    try:
        apigw.get_domain_name(domainName=edge_domain)
        left = "present"
    except ClientError as exc:
        left = exc.response["Error"]["Code"]
    assert left == "NotFoundException", f"the refused EDGE domain must not exist, got {left!r}"

    if cert_region != ctx.region:
        return  # a REGIONAL domain reads its certificate from its own region only
    created = _patient(lambda: apigw.create_domain_name(
        domainName=regional_domain, regionalCertificateArn=cert_arn, securityPolicy="TLS_1_2",
        endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
    ))
    ctx.on_cleanup(_teardown(
        lambda: _patient(lambda: apigw.delete_domain_name(domainName=regional_domain)),
        "NotFoundException",
    ))
    assert (created["domainName"], created["regionalCertificateArn"],
            created["endpointConfiguration"]["types"]) == (regional_domain, cert_arn, ["REGIONAL"]), (
        f"the same certificate must serve a REGIONAL domain, got {created!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
