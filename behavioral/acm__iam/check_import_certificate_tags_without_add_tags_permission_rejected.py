"""import-certificate-tags-without-add-tags-permission-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "import-certificate-tags-without-add-tags-permission-rejected"
GROUP = "authorization"
SERVICES = ["acm", "iam"]

_SESSION = "acm-tagged-import"
_POLICY = "acm-import-scope"
_NOT_FOUND = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _pem_pair(common_name: str) -> tuple[bytes, bytes]:
    """A two-day self-signed RSA certificate for ``common_name`` and its unencrypted key, as PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=10))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _put_policy(iam, role: str, actions: list) -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(doc))


def _assumable_role(ctx, iam) -> tuple[str, str]:
    """A role principals of this account may assume, with no permissions yet; (name, arn)."""
    name = ctx.unique_name("sim2real-xsvc-acmtag-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _acm_as(ctx, role_arn: str):
    """An ACM client signing as a session of ``role_arn``, retried while the new trust propagates."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    return ctx.client(
        "acm",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


def _once_granted(call):
    """``call()``, retried while a policy just written is still propagating to the role."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _arns_for_domain(acm, domain: str) -> list:
    return sorted(
        summary["CertificateArn"]
        for page in acm.get_paginator("list_certificates").paginate()
        for summary in page["CertificateSummaryList"]
        if summary["DomainName"] == domain
    )


def _listed_once_visible(acm, domain: str, arn: str, budget_s: float = 60.0) -> list:
    """The ARNs listed for ``domain`` once the newly imported ``arn`` is among them."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _arns_for_domain(acm, domain)
        if arn in listed or time.monotonic() > deadline:
            return listed
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportCertificate with Tags also needs acm:AddTagsToCertificate: a role holding only
    ImportCertificate imports untagged, is refused a tagged import that stores nothing, and the
    identical tagged import succeeds with its tags once the role is granted AddTagsToCertificate.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/import-certificate-api-cli.html
    """
    iam = ctx.client("iam")
    admin = ctx.client("acm")
    role_name, role_arn = _assumable_role(ctx, iam)
    _put_policy(iam, role_name, ["acm:ImportCertificate"])
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY), "NoSuchEntity")
    )
    acm = _acm_as(ctx, role_arn)

    # Positive control: an untagged import with only ImportCertificate granted.
    plain_domain = f"{ctx.unique_name('plain')}.example.com"
    plain_cert, plain_key = _pem_pair(plain_domain)
    plain_arn = _once_granted(
        lambda: acm.import_certificate(Certificate=plain_cert, PrivateKey=plain_key)
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_certificate(CertificateArn=plain_arn), _NOT_FOUND))
    admin.add_tags_to_certificate(
        CertificateArn=plain_arn, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    status = admin.describe_certificate(CertificateArn=plain_arn)["Certificate"]["Status"]
    assert status == "ISSUED", f"the untagged import should be ISSUED, got {status!r}"

    # The one break: the same kind of import, now carrying Tags.
    tagged_domain = f"{ctx.unique_name('tagged')}.example.com"
    tagged_cert, tagged_key = _pem_pair(tagged_domain)
    wanted = [{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": "blue"}]

    def tagged_import():
        return acm.import_certificate(Certificate=tagged_cert, PrivateKey=tagged_key, Tags=wanted)

    code, message = _refusal(tagged_import)
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION} is not authorized "
        f"to perform: acm:AddTagsToCertificate on resource: arn:aws:acm:{ctx.region}:{ctx.account}:"
        "certificate/* because no identity-based policy allows the acm:AddTagsToCertificate action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"expected AccessDeniedException {expected!r}, got {code!r} {message!r}"
    )
    stray = _arns_for_domain(admin, tagged_domain)
    for arn in stray:
        ctx.on_cleanup(_teardown(lambda a=arn: admin.delete_certificate(CertificateArn=a), _NOT_FOUND))
    assert not stray, f"the refused import still stored {len(stray)} certificate(s)"

    # Restore: grant AddTagsToCertificate and send the identical tagged import.
    _put_policy(iam, role_name, ["acm:ImportCertificate", "acm:AddTagsToCertificate"])
    tagged_arn = _once_granted(tagged_import)["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_certificate(CertificateArn=tagged_arn), _NOT_FOUND))
    stored = {t["Key"]: t.get("Value") for t in admin.list_tags_for_certificate(CertificateArn=tagged_arn)["Tags"]}
    assert stored == {"sim2real": CHECK, "team": "blue"}, (
        f"the granted import should carry exactly its two tags, got {stored!r}"
    )
    listed = _listed_once_visible(admin, tagged_domain, tagged_arn)
    assert listed == [tagged_arn], f"expected only the granted import listed for its domain, got {len(listed)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
