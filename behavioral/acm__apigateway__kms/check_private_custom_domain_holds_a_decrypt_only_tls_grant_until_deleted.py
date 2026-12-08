"""private-custom-domain-holds-a-decrypt-only-tls-grant-until-deleted."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-custom-domain-holds-a-decrypt-only-tls-grant-until-deleted"
GROUP = "cross-service"
SERVICES = ["acm", "apigateway", "kms"]

_GRANT_BUDGET_S = 900
_RETIRE_BUDGET_S = 600


def _self_signed(host: str) -> tuple[bytes, bytes]:
    """A PEM certificate and RSA-2048 key for ``host``, valid for two days."""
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
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _cert_grants(kms, key_id: str, cert_arn: str) -> list[dict]:
    """Every grant on ``key_id`` whose encryption-context constraint names ``cert_arn``."""
    found = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        for grant in page["Grants"]:
            constraints = grant.get("Constraints") or {}
            ctx_maps = [constraints.get("EncryptionContextEquals") or {},
                        constraints.get("EncryptionContextSubset") or {}]
            if any(m.get("aws:acm:arn") == cert_arn for m in ctx_maps):
                found.append(grant)
    return found


def _poll(read, done, budget_s: float, what: str):
    """``read()`` until ``done(value)``; raises naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_domain(apigw, name: str, domain_id: str) -> None:
    """Delete the private domain, backing off on the delete's own rate limit, until it is gone."""
    for attempt in range(8):
        try:
            apigw.delete_domain_name(domainName=name, domainNameId=domain_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 30))
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            apigw.get_domain_name(domainName=name, domainNameId=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"private domain {name} still readable 120s after its delete")


def _delete_certificate(acm, arn: str) -> None:
    """Delete the certificate, waiting out an association that is still being released."""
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
            time.sleep(min(2 ** attempt, 30))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A private custom domain gives TLS Connection Manager a Decrypt-only grant on aws/acm, bound
    to the certificate and domain ARNs by an exact encryption context, retired when it is deleted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/data-protection-encryption.html
    Reference: https://docs.aws.amazon.com/acm/latest/userguide/data-protection.html
    """
    acm = ctx.client("acm")
    apigw = ctx.client("apigateway")
    kms = ctx.client("kms")
    host = f"{ctx.unique_name('sim2real-tlsgrant-')}.example.com"

    cert_pem, key_pem = _self_signed(host)
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda arn=cert_arn: _delete_certificate(acm, arn))
    cert_id = r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    assert re.fullmatch(f"arn:aws:acm:{ctx.region}:{ctx.account}:certificate/{cert_id}", cert_arn), (
        f"ImportCertificate returned a {len(cert_arn)}-char value that is not an ACM certificate ARN"
    )

    key_meta = kms.describe_key(KeyId="alias/aws/acm")["KeyMetadata"]
    assert key_meta["KeyManager"] == "AWS", (
        f"alias/aws/acm resolved to a key managed by {key_meta['KeyManager']!r}, expected 'AWS'"
    )
    key_id = key_meta["KeyId"]
    before = _cert_grants(kms, key_id, cert_arn)
    assert before == [], f"an unassociated certificate already has grants: {before!r}"

    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
        }],
    })
    created = apigw.create_domain_name(
        domainName=host,
        certificateArn=cert_arn,
        endpointConfiguration={"types": ["PRIVATE"]},
        securityPolicy="TLS_1_2",
        policy=policy,
        tags={"sim2real": CHECK},
    )
    domain_id = created["domainNameId"]
    domain_arn = created["domainNameArn"]
    ctx.on_cleanup(lambda n=host, d=domain_id: _delete_domain(apigw, n, d))
    assert re.fullmatch(r"[a-z0-9]+", domain_id), (
        f"domainNameId of {len(domain_id)} chars is not a lowercase alphanumeric id"
    )
    arn_shape = f"arn:aws:apigateway:{ctx.region}:{ctx.account}:/domainnames/{host}+{domain_id}"
    assert domain_arn == arn_shape, (
        "domainNameArn is not arn:aws:apigateway:<region>:<account>:/domainnames/<name>+<id>"
    )

    grants = _poll(lambda: _cert_grants(kms, key_id, cert_arn), bool,
                   min(_GRANT_BUDGET_S, (ctx.time_left() or _GRANT_BUDGET_S) - 300),
                   "no grant naming the certificate appeared on aws/acm")
    assert len(grants) == 1, f"expected one grant for the domain, got {len(grants)}: {grants!r}"
    grant = grants[0]
    # The grantee is TLS Connection Manager's Regional service principal.
    tls_manager = f"tlsconnectionmanager.{ctx.region}.amazonaws.com"
    assert grant["GranteePrincipal"] == tls_manager, (
        f"grant's grantee is {grant['GranteePrincipal']!r}, expected {tls_manager!r}"
    )
    assert grant["Operations"] == ["Decrypt"], (
        f"grant allows {grant['Operations']!r}, expected only ['Decrypt']"
    )
    expected_context = {"aws:acm:arn": cert_arn, "aws:apigateway:arn": domain_arn}
    assert grant.get("Constraints") == {"EncryptionContextEquals": expected_context}, (
        f"grant constraints are {grant.get('Constraints')!r}, expected an exact encryption "
        f"context naming the certificate and the domain {domain_arn.split('/')[-1]!r}"
    )

    _poll(lambda: apigw.get_domain_name(domainName=host, domainNameId=domain_id)["domainNameStatus"],
          lambda s: s not in ("PENDING", "UPDATING"),
          min(_GRANT_BUDGET_S, (ctx.time_left() or _GRANT_BUDGET_S) - 300),
          "the private domain never left its provisioning state")
    _delete_domain(apigw, host, domain_id)

    left = _poll(lambda: _cert_grants(kms, key_id, cert_arn), lambda g: g == [],
                 min(_RETIRE_BUDGET_S, (ctx.time_left() or _RETIRE_BUDGET_S) - 120),
                 "the certificate's grant was not retired after its domain was deleted")
    assert left == [], f"grants still naming the certificate: {left!r}"
    in_use = _poll(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda users: users == [], 120, "the certificate kept a user after its domain was deleted")
    assert in_use == [], f"certificate still lists {len(in_use)} user(s) after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
