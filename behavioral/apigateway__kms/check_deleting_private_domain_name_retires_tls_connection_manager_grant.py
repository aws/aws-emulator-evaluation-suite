"""deleting-private-domain-name-retires-tls-connection-manager-grant."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-private-domain-name-retires-tls-connection-manager-grant"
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


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a private custom domain name retires the TLS connection manager's grant on the
    ACM managed key, so the certificate's private key is no longer decryptable for that domain.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/data-protection-encryption.html
    """
    apigw = ctx.client("apigateway")
    acm = ctx.client("acm")
    kms = ctx.client("kms")

    host = ctx.unique_name("tlsretire-").lower()[:60] + ".example.com"
    pem_cert, pem_key = _self_signed(host)
    cert_arn = acm.import_certificate(
        Certificate=pem_cert,
        PrivateKey=pem_key,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda arn=cert_arn: _drop_certificate(acm, arn))

    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
        }],
    })
    created = _create_domain(
        apigw,
        domainName=host,
        certificateArn=cert_arn,
        endpointConfiguration={"types": ["PRIVATE"]},
        securityPolicy="TLS_1_2",
        policy=policy,
        tags={"sim2real": CHECK},
    )
    domain_id = created["domainNameId"]
    domain_arn = created["domainNameArn"]
    ctx.on_cleanup(lambda n=host, d=domain_id: _drop_domain(apigw, n, d))

    grantee = f"tlsconnectionmanager.{ctx.region}.amazonaws.com"
    key_id = kms.describe_key(KeyId="alias/aws/acm")["KeyMetadata"]["KeyId"]

    grants: list[dict] = []
    deadline = time.monotonic() + min(180.0, ctx.time_left() - 120.0)
    while True:
        grants = _tls_grants_for(kms, key_id, grantee, cert_arn)
        if grants or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert len(grants) == 1, f"expected one grant while the domain name exists, found {len(grants)}"
    grant_id = grants[0]["GrantId"]
    context = grants[0]["Constraints"]["EncryptionContextEquals"]
    assert context.get("aws:apigateway:arn") == domain_arn, (
        f"the grant is not bound to this domain name; context keys {sorted(context)!r}"
    )

    apigw.delete_domain_name(domainName=host, domainNameId=domain_id)
    try:
        still = apigw.get_domain_name(domainName=host, domainNameId=domain_id)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"the deleted domain name still reads back: {still.get('domainNameStatus')!r}")
    assert code == "NotFoundException", f"reading the deleted domain name gave {code!r}: {message!r}"
    assert message == "Invalid domain name identifier specified", f"reading the deleted domain name gave the message {message!r}"

    remaining: list[dict] = grants
    deadline = time.monotonic() + min(240.0, ctx.time_left() - 60.0)
    while True:
        remaining = _tls_grants_for(kms, key_id, grantee, cert_arn)
        if not remaining or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert remaining == [], (
        f"{len(remaining)} TLS connection manager grant(s) for the certificate outlived the domain "
        f"name; the original grant still listed: {any(g['GrantId'] == grant_id for g in remaining)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
