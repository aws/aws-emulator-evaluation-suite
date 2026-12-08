"""certificate-behind-a-private-custom-domain-cannot-be-deleted-rejected."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "certificate-behind-a-private-custom-domain-cannot-be-deleted-rejected"
GROUP = "cross-service"
SERVICES = ["acm", "apigateway", "kms"]

_ASSOCIATE_BUDGET_S = 900
_RELEASE_BUDGET_S = 600


def _pem_pair(host: str) -> tuple[bytes, bytes]:
    """A self-issued certificate for ``host`` and its RSA-2048 private key, both PEM."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(private, hashes.SHA256())
    )
    return (
        certificate.public_bytes(serialization.Encoding.PEM),
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def _grant_ids(kms, key_id: str, cert_arn: str) -> list[str]:
    """Ids of the grants on ``key_id`` whose exact encryption context names ``cert_arn``."""
    ids = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        for grant in page["Grants"]:
            context = (grant.get("Constraints") or {}).get("EncryptionContextEquals") or {}
            if context.get("aws:acm:arn") == cert_arn:
                ids.append(grant["GrantId"])
    return ids


def _wait_for(read, ok, budget_s: float, what: str):
    """Re-read until ``ok`` holds; on timeout raise with ``what`` and the final value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} after {budget_s:.0f}s; last value {value!r}")
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _remove_domain(apigw, name: str, domain_id: str) -> None:
    """DeleteDomainName with a bounded back-off on its rate limit, then wait until it is gone."""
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
    raise AssertionError(f"domain {name} was still readable 120s after DeleteDomainName")


def _remove_certificate(acm, arn: str) -> None:
    """DeleteCertificate, waiting with back-off while a released association still holds it."""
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ACM refuses to delete a certificate a private custom domain uses, leaving its aws/acm grant
    in place; once the domain is deleted and the grant retired, the same delete succeeds.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-private-custom-domains.html
    Reference: https://docs.aws.amazon.com/acm/latest/userguide/data-protection.html
    """
    acm = ctx.client("acm")
    apigw = ctx.client("apigateway")
    kms = ctx.client("kms")
    host = f"{ctx.unique_name('sim2real-certhold-')}.example.com"

    body, private = _pem_pair(host)
    cert_arn = acm.import_certificate(
        Certificate=body, PrivateKey=private, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda arn=cert_arn: _remove_certificate(acm, arn))
    uuid = r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    assert re.fullmatch(f"arn:aws:acm:{ctx.region}:{ctx.account}:certificate/{uuid}", cert_arn), (
        f"the imported certificate's ARN ({len(cert_arn)} chars) is not an ACM certificate ARN"
    )
    key_id = kms.describe_key(KeyId="alias/aws/acm")["KeyMetadata"]["KeyId"]

    resource_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
        }],
    })
    domain = apigw.create_domain_name(
        domainName=host,
        certificateArn=cert_arn,
        endpointConfiguration={"types": ["PRIVATE"]},
        securityPolicy="TLS_1_2",
        policy=resource_policy,
        tags={"sim2real": CHECK},
    )
    domain_id = domain["domainNameId"]
    ctx.on_cleanup(lambda n=host, d=domain_id: _remove_domain(apigw, n, d))
    assert re.fullmatch(r"[a-z0-9]+", domain_id), (
        f"the private domain's domainNameId ({len(domain_id)} chars) is not lowercase alphanumeric"
    )
    own_arn = f"arn:aws:apigateway:{ctx.region}:{ctx.account}:/domainnames/{host}+{domain_id}"
    assert domain["domainNameArn"] == own_arn, (
        "domainNameArn is not arn:aws:apigateway:<region>:<account>:/domainnames/<name>+<id>"
    )

    held = _wait_for(lambda: _grant_ids(kms, key_id, cert_arn), lambda ids: len(ids) == 1,
                     min(_ASSOCIATE_BUDGET_S, (ctx.time_left() or _ASSOCIATE_BUDGET_S) - 300),
                     "the domain's grant on aws/acm never appeared")
    users = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda u: u == [domain["domainNameArn"]], 120,
        "the certificate never listed the private domain as its user")
    assert users == [domain["domainNameArn"]], f"InUseBy lists {len(users)} user(s), expected 1"

    code, message = _error(lambda: acm.delete_certificate(CertificateArn=cert_arn))
    assert code == "ResourceInUseException", (
        f"deleting a certificate a private domain uses gave {code!r}, "
        "expected 'ResourceInUseException'"
    )
    assert message.startswith("Certificate ") and message.endswith(" is in use."), (
        f"refusal message ({len(message)} chars) is not 'Certificate <arn> ... is in use.'"
    )
    assert cert_arn in message, "the in-use refusal message does not name the certificate"

    status = acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]["Status"]
    assert status == "ISSUED", f"refused certificate is now {status!r}, expected 'ISSUED'"
    assert _grant_ids(kms, key_id, cert_arn) == held, (
        "the refused delete changed the certificate's grants on aws/acm"
    )

    _wait_for(lambda: apigw.get_domain_name(domainName=host, domainNameId=domain_id)
              ["domainNameStatus"], lambda s: s not in ("PENDING", "UPDATING"),
              min(_ASSOCIATE_BUDGET_S, (ctx.time_left() or _ASSOCIATE_BUDGET_S) - 300),
              "the private domain stayed in a provisioning state")
    _remove_domain(apigw, host, domain_id)
    _wait_for(lambda: _grant_ids(kms, key_id, cert_arn), lambda ids: ids == [],
              min(_RELEASE_BUDGET_S, (ctx.time_left() or _RELEASE_BUDGET_S) - 120),
              "the grant was still on aws/acm after the domain was deleted")
    _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda u: u == [], 120, "the certificate still listed a user after the domain was deleted")

    acm.delete_certificate(CertificateArn=cert_arn)
    gone, said = _error(lambda: acm.describe_certificate(CertificateArn=cert_arn))
    assert gone == "ResourceNotFoundException", (
        f"describing the deleted certificate gave {gone!r}, expected 'ResourceNotFoundException'"
    )
    assert said.startswith("Could not find certificate ") and said.endswith("."), (
        f"the not-found message ({len(said)} chars) is not 'Could not find certificate <arn>.'"
    )
    assert cert_arn in said, "the not-found message does not name the deleted certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
