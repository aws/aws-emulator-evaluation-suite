"""regional-domain-holds-aws-acm-key-grant-and-certificate-delete-rejected-while-in-use."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "regional-domain-holds-aws-acm-key-grant-and-certificate-delete-rejected-while-in-use"
GROUP = "overly-permissive"
SERVICES = ["acm", "apigateway", "kms"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_THROTTLED = ("TooManyRequestsException", "ThrottlingException", "Throttling")


def _self_signed(domain: str) -> tuple[bytes, bytes]:
    """A PEM certificate and its unencrypted PEM private key for ``domain``."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _backoff(fn, codes=_THROTTLED, attempts=8):
    """``fn()``, retried with backoff while it answers one of ``codes``."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _template(message: str, cert_arn: str, account: str) -> str:
    """``message`` with the certificate ARN and then the account replaced by placeholders."""
    return message.replace(cert_arn, "<arn>").replace(account, "<account>")


def _cert_grants(kms, key_id: str, cert_arn: str) -> list[dict]:
    """The grants on ``key_id`` that name ``cert_arn``."""
    found = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        found.extend(g for g in page["Grants"] if cert_arn in json.dumps(g, default=str))
    return found


def _poll(read, done, *, budget_s: float, what: str):
    """``read()`` until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_certificate(acm, arn: str) -> None:
    """Delete ``arn``, waiting out the in-use window while the domain's grant retires."""
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ResourceInUseException",) + _THROTTLED or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _delete_domain(apigw, domain: str) -> None:
    try:
        _backoff(lambda: apigw.delete_domain_name(domainName=domain))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A regional domain using an imported certificate holds a grant on the AWS managed aws/acm key
    that names the certificate and blocks its deletion; deleting the domain retires that grant, and
    the same DeleteCertificate then succeeds.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/data-protection.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-regional-api-custom-domain-create.html
    """
    acm, apigw, kms = ctx.client("acm"), ctx.client("apigateway"), ctx.client("kms")
    domain = f"{ctx.unique_name('sim2real-xsvc-acmkey')}.example.com"
    cert_pem, key_pem = _self_signed(domain)

    cert_arn = _backoff(lambda: acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))["CertificateArn"]
    ctx.on_cleanup(lambda arn=cert_arn: _delete_certificate(acm, arn))
    cert_shape = rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/{_UUID}"
    assert re.fullmatch(cert_shape, cert_arn), (
        f"ImportCertificate returned a CertificateArn of {len(cert_arn)} characters not shaped "
        "arn:<partition>:acm:<region>:<account>:certificate/<uuid>"
    )

    meta = kms.describe_key(KeyId="alias/aws/acm")["KeyMetadata"]
    facts = (meta["KeyManager"], meta["KeyState"], meta["KeyUsage"])
    assert facts == ("AWS", "Enabled", "ENCRYPT_DECRYPT"), (
        f"alias/aws/acm after an import is (KeyManager, KeyState, KeyUsage) {facts!r}, "
        "expected ('AWS', 'Enabled', 'ENCRYPT_DECRYPT')"
    )
    key_id = meta["KeyId"]
    assert re.fullmatch(_UUID, key_id), (
        f"DescribeKey on alias/aws/acm returned a KeyId of {len(key_id)} characters, not a UUID"
    )
    before = _cert_grants(kms, key_id, cert_arn)
    assert before == [], f"{len(before)} grant(s) name the certificate before any service uses it"

    created = _backoff(lambda: apigw.create_domain_name(
        domainName=domain,
        regionalCertificateArn=cert_arn,
        endpointConfiguration={"types": ["REGIONAL"]},
        securityPolicy="TLS_1_2",
        tags={"sim2real": CHECK},
    ))
    ctx.on_cleanup(lambda d=domain: _delete_domain(apigw, d))
    assert created["regionalCertificateArn"] == cert_arn, (
        "CreateDomainName recorded a different regionalCertificateArn than the imported one"
    )

    grants = _poll(lambda: _cert_grants(kms, key_id, cert_arn), lambda g: len(g) >= 1,
                   budget_s=180, what="a grant on aws/acm naming the certificate")
    ops = sorted({op for g in grants for op in g["Operations"]})
    assert "Decrypt" in ops, f"the certificate's grants allow {ops!r}, which lacks Decrypt"

    # InUseBy names the resources serving the domain, which are the service's own, not the domain.
    _poll(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda users: len(users) >= 1,
        budget_s=300, what="InUseBy listing a user of the certificate")

    code, message = _refusal(lambda: acm.delete_certificate(CertificateArn=cert_arn))
    got = (code, _template(message, cert_arn, ctx.account))
    assert got == ("ResourceInUseException", "Certificate <arn> in account <account> is in use."), (
        f"DeleteCertificate on the in-use certificate answered {got!r}"
    )
    status = acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]["Status"]
    assert status == "ISSUED", f"the refused delete left the certificate {status!r}, not ISSUED"

    _delete_domain(apigw, domain)
    _poll(lambda: _cert_grants(kms, key_id, cert_arn), lambda g: g == [],
          budget_s=300, what="the certificate's grant retired after the domain delete")

    _delete_certificate(acm, cert_arn)
    code, message = _refusal(lambda: acm.describe_certificate(CertificateArn=cert_arn))
    gone = (code, _template(message, cert_arn, ctx.account))
    assert gone == ("ResourceNotFoundException", "Could not find certificate <arn>."), (
        f"DescribeCertificate after the delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
