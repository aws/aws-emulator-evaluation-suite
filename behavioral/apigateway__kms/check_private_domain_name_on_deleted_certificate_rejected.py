"""private-domain-name-on-deleted-certificate-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-domain-name-on-deleted-certificate-rejected"
GROUP = "tls-key-grants"
SERVICES = ["apigateway", "kms"]

def _self_signed(host: str) -> tuple[bytes, bytes]:
    """A throwaway RSA certificate and key for ``host``, valid from yesterday for 30 days."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem_cert = cert.public_bytes(serialization.Encoding.PEM)
    pem_key = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return pem_cert, pem_key


def _drop_certificate(acm, arn: str) -> None:
    """Delete the certificate once no domain name holds it; a release can lag the domain delete."""
    delay = 2.0
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _drop_domain(apigw, name: str, domain_id: str) -> None:
    try:
        apigw.delete_domain_name(domainName=name, domainNameId=domain_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _create_domain(apigw, **kwargs) -> dict:
    """CreateDomainName, backing off on its documented request throttle."""
    delay = 2.0
    for attempt in range(6):
        try:
            return apigw.create_domain_name(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 5:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _domains_named(apigw, host: str) -> list[dict]:
    """Every private and public domain name the caller owns that is called ``host``."""
    found, position = [], None
    while True:
        kwargs = {"limit": 500}
        if position:
            kwargs["position"] = position
        page = apigw.get_domain_names(**kwargs)
        found += [d for d in page.get("items", []) if d.get("domainName") == host]
        position = page.get("position")
        if not position:
            return found


def _tls_grants_for(kms, key_id: str, grantee: str, cert_arn: str) -> list[dict]:
    """Every grant on ``key_id`` held by the TLS connection manager for ``cert_arn``."""
    found, marker = [], None
    while True:
        kwargs = {"KeyId": key_id}
        if marker:
            kwargs["Marker"] = marker
        page = kms.list_grants(**kwargs)
        for grant in page.get("Grants", []):
            context = (grant.get("Constraints") or {}).get("EncryptionContextEquals") or {}
            if grant.get("GranteePrincipal") == grantee and context.get("aws:acm:arn") == cert_arn:
                found.append(grant)
        if not page.get("Truncated"):
            return found
        marker = page["NextMarker"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A private custom domain name naming a deleted certificate is refused and leaves no domain
    name and no TLS connection manager grant; a live certificate for the same name is accepted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-private-custom-domains.html
    """
    apigw = ctx.client("apigateway")
    acm = ctx.client("acm")
    kms = ctx.client("kms")

    host = ctx.unique_name("tlsgone-").lower()[:60] + ".example.com"
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
        }],
    })
    grantee = f"tlsconnectionmanager.{ctx.region}.amazonaws.com"

    pem_cert, pem_key = _self_signed(host)
    dead_arn = acm.import_certificate(
        Certificate=pem_cert,
        PrivateKey=pem_key,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda arn=dead_arn: _drop_certificate(acm, arn))
    acm.delete_certificate(CertificateArn=dead_arn)
    try:
        still = acm.describe_certificate(CertificateArn=dead_arn)["Certificate"]["Status"]
    except ClientError as exc:
        still = exc.response["Error"]["Code"]
    assert still == "ResourceNotFoundException", f"the deleted certificate still reads as {still!r}"

    try:
        accepted = _create_domain(
            apigw,
            domainName=host,
            certificateArn=dead_arn,
            endpointConfiguration={"types": ["PRIVATE"]},
            securityPolicy="TLS_1_2",
            policy=policy,
            tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        ctx.on_cleanup(
            lambda d=accepted["domainNameId"]: _drop_domain(apigw, host, d)
        )
        raise AssertionError("a private domain name on a deleted certificate was created")
    assert code == "BadRequestException", f"refusal code was {code!r}: {message!r}"
    expected = "The certificate provided must be owned by the account creating the domain."
    assert message == expected, f"refusal message was {message!r}"

    refused_at = time.monotonic()
    assert _domains_named(apigw, host) == [], "the refused request still left a domain name"
    key_id = kms.describe_key(KeyId="alias/aws/acm")["KeyMetadata"]["KeyId"]

    # The same request on a live certificate for the same name is accepted and granted.
    live_started = time.monotonic()
    pem_cert, pem_key = _self_signed(host)
    live_arn = acm.import_certificate(
        Certificate=pem_cert,
        PrivateKey=pem_key,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda arn=live_arn: _drop_certificate(acm, arn))
    created = _create_domain(
        apigw,
        domainName=host,
        certificateArn=live_arn,
        endpointConfiguration={"types": ["PRIVATE"]},
        securityPolicy="TLS_1_2",
        policy=policy,
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda d=created["domainNameId"]: _drop_domain(apigw, host, d))
    listed = _domains_named(apigw, host)
    assert [d.get("domainNameId") for d in listed] == [created["domainNameId"]], (
        f"expected the accepted domain name alone under the name, listed {len(listed)}"
    )

    grants: list[dict] = []
    deadline = time.monotonic() + min(180.0, ctx.time_left() - 60.0)
    while True:
        grants = _tls_grants_for(kms, key_id, grantee, live_arn)
        if grants or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert len(grants) == 1, f"the accepted domain name has {len(grants)} grant(s), expected one"
    assert grants[0]["Constraints"]["EncryptionContextEquals"] == {
        "aws:acm:arn": live_arn,
        "aws:apigateway:arn": created["domainNameArn"],
    }, "the accepted domain name's grant is not bound to its certificate and ARN"

    # Grants are created asynchronously: the refused request is read for a grant only once at
    # least three times the accepted request's own grant latency has passed since the refusal.
    latency = time.monotonic() - live_started
    hold_until = refused_at + 3 * latency
    while time.monotonic() < hold_until:
        time.sleep(min(2.0, max(0.0, hold_until - time.monotonic())))
    leaked = _tls_grants_for(kms, key_id, grantee, dead_arn)
    assert leaked == [], f"{len(leaked)} grant(s) exist for the deleted certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
