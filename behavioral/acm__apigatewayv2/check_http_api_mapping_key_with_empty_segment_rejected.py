"""http-api-mapping-key-with-empty-segment-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "http-api-mapping-key-with-empty-segment-rejected"
GROUP = "custom-domain"
SERVICES = ["acm", "apigatewayv2"]

_TAGS = {"sim2real": CHECK}
_TAG_LIST = [{"Key": "sim2real", "Value": CHECK}]
# The refusal AWS returns for a key with an empty path segment.
_WANT = (400, "BadRequestException",
         "API mapping key should not start with a '/' or have consecutive '/'s.")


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
    """fn() retried only while the API answers TooManyRequestsException, bounded."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(pause_s * (attempt + 1))
    raise AssertionError("unreachable")


def _certificate_for(name):
    """A self-signed RSA-2048 certificate and key for ``name``, as PEM bytes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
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


def _refusal(fn):
    """(status, code, message) of the ClientError fn() raises; RAISES when fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    raise AssertionError("the call was accepted, expected a refusal")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApiMapping refuses a multi-level key with an empty segment (``orders//v1``) with 400
    BadRequestException and adds no mapping, while the same key without the empty segment maps.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-mappings.html
    """
    agw, acm = ctx.client("apigatewayv2"), ctx.client("acm")
    api = agw.create_api(Name=ctx.unique_name("sim2real-behav-mke-"), ProtocolType="HTTP",
                         Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    agw.create_stage(ApiId=api_id, StageName="$default")

    domain = ctx.unique_name("sim2real-mke-") + ".example.com"
    cert_pem, key_pem = _certificate_for(domain)
    cert_arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem,
                                      Tags=_TAG_LIST)["CertificateArn"]
    ctx.on_cleanup(lambda: _release_certificate(acm, cert_arn))
    _patient(lambda: agw.create_domain_name(DomainName=domain, Tags=_TAGS, DomainNameConfigurations=[
        {"CertificateArn": cert_arn, "EndpointType": "REGIONAL", "SecurityPolicy": "TLS_1_2"}]))
    ctx.on_cleanup(_teardown(lambda: _patient(lambda: agw.delete_domain_name(DomainName=domain)),
                             "NotFoundException"))

    got = _refusal(lambda: agw.create_api_mapping(DomainName=domain, ApiId=api_id,
                                                  Stage="$default", ApiMappingKey="orders//v1"))
    assert got == _WANT, f"a mapping key with an empty segment answered {got!r}"

    # Legal neighbour: the same two segments without the empty one map.
    mapping = agw.create_api_mapping(DomainName=domain, ApiId=api_id, Stage="$default",
                                     ApiMappingKey="orders/v1")
    ctx.on_cleanup(_teardown(
        lambda: agw.delete_api_mapping(DomainName=domain, ApiMappingId=mapping["ApiMappingId"]),
        "NotFoundException",
    ))
    keys = [m["ApiMappingKey"] for m in agw.get_api_mappings(DomainName=domain)["Items"]]
    assert keys == ["orders/v1"], f"the domain must hold only the accepted mapping, got {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
