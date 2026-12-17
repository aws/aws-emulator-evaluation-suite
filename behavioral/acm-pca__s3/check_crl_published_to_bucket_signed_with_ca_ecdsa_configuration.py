"""crl-published-to-bucket-signed-with-ca-ecdsa-configuration."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID, SignatureAlgorithmOID

from behavioral_harness import tags

CHECK = "crl-published-to-bucket-signed-with-ca-ecdsa-configuration"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

_ROOT_TEMPLATE = "arn:aws:acm-pca:::template/RootCACertificate/V1"
_CRL_WAIT_S = 1500.0


def _bucket(ctx, s3) -> str:
    """A tagged, public-access-blocked bucket of this check's own."""
    name = ctx.unique_name("sim2real-xsvc-crlsig-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(
        Bucket=name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    return name


def _drop_bucket(s3, name: str) -> None:
    """Empty and delete ``name``; an object written during the delete earns another round."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty":
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"bucket {name} still held objects after 6 empty-and-delete rounds")


def _grant(ctx, s3, bucket: str) -> None:
    """Let the Private CA service principal of this account write into ``bucket``."""
    scoped = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "acm-pca.amazonaws.com"},
                "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl",
                           "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": scoped,
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def _retire_ca(pca, arn: str) -> None:
    """Delete the CA with the shortest restore window and wait until it reads DELETED."""
    deadline = time.monotonic() + 50
    deleted = False
    while time.monotonic() < deadline:
        try:
            status = pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
                "CertificateAuthority"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if status == "CREATING":
            time.sleep(2)
            continue
        if status == "ACTIVE":
            pca.update_certificate_authority(
                CertificateAuthorityArn=arn, Status="DISABLED",
                RevocationConfiguration={"CrlConfiguration": {"Enabled": False}},
            )
        if not deleted:
            pca.delete_certificate_authority(CertificateAuthorityArn=arn,
                                             PermanentDeletionTimeInDays=7)
            deleted = True
        time.sleep(1)
    raise AssertionError(f"certificate authority {arn} did not reach DELETED within 50 s")


def _keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _ca_id(arn: str) -> str:
    """The CA id: the segment after ``certificate-authority/`` in the ARN's resource."""
    kind, _, ident = arn.split(":", 5)[5].partition("/")
    assert kind == "certificate-authority" and ident, f"unexpected CA ARN form {arn!r}"
    return ident


def _issued_pem(pca, ca_arn: str, cert_arn: str) -> str:
    pca.get_waiter("certificate_issued").wait(
        CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn,
        WaiterConfig={"Delay": 2, "MaxAttempts": 60},
    )
    return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)[
        "Certificate"]


def _activate(pca, arn: str, signing: str) -> None:
    """Self-sign the CA's CSR with the root template, import it and wait for ACTIVE."""
    pca.get_waiter("certificate_authority_csr_created").wait(
        CertificateAuthorityArn=arn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr.encode(), SigningAlgorithm=signing,
        TemplateArn=_ROOT_TEMPLATE, Validity={"Value": 2, "Type": "YEARS"},
        IdempotencyToken=uuid.uuid4().hex,
    )["CertificateArn"]
    pem = _issued_pem(pca, arn, root_arn)
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=arn,
                                                 Certificate=pem.encode())
    deadline = time.monotonic() + 60
    while True:
        status = pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
            "CertificateAuthority"]["Status"]
        if status == "ACTIVE":
            return
        assert time.monotonic() < deadline, f"CA did not become ACTIVE after import: {status!r}"
        time.sleep(2)


def _await_object(s3, bucket: str, key: str, budget_s: float) -> bytes:
    """The bytes at ``key`` once the service has published them; raises when the wait runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            return s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchKey":
                raise
        assert time.monotonic() < deadline, (
            f"no object appeared at {key!r} within {budget_s:.0f} s; bucket held {_keys(s3, bucket)!r}"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _ca_cert(pca, arn: str) -> x509.Certificate:
    pem = pca.get_certificate_authority_certificate(CertificateAuthorityArn=arn)["Certificate"]
    return x509.load_pem_x509_certificate(pem.encode())


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An EC_prime256v1 / SHA256WITHECDSA CA publishes, unprompted, an empty CRL to crl/<CA id>.crl
    whose issuer is the configured subject and whose ecdsa-with-SHA256 signature verifies.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    _grant(ctx, s3, bucket)
    common_name = f"{ctx.unique_name('crl-ec-')}.example.com"

    arn = None
    for attempt in range(6):
        try:
            arn = pca.create_certificate_authority(
                CertificateAuthorityConfiguration={
                    "KeyAlgorithm": "EC_prime256v1",
                    "SigningAlgorithm": "SHA256WITHECDSA",
                    "Subject": {"CommonName": common_name, "Organization": "Example Corp",
                                "Country": "US"},
                },
                RevocationConfiguration={"CrlConfiguration": {
                    "Enabled": True, "ExpirationInDays": 3, "S3BucketName": bucket,
                    "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL",
                }},
                CertificateAuthorityType="ROOT",
                UsageMode="SHORT_LIVED_CERTIFICATE",
                IdempotencyToken=uuid.uuid4().hex,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["CertificateAuthorityArn"]
            break
        except ClientError as exc:
            # A fresh bucket policy can take a moment to be honoured by the service.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda a=arn: _retire_ca(pca, a))
    _activate(pca, arn, "SHA256WITHECDSA")

    ca_cert = _ca_cert(pca, arn)
    key = ca_cert.public_key()
    assert isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp256r1", (
        f"the CA key must be EC on secp256r1, got {type(key).__name__} {getattr(key, 'curve', None)!r}"
    )
    expected_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Corp"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    assert set(ca_cert.subject) == set(expected_subject), (
        f"the CA subject must be {expected_subject.rfc4514_string()!r}, "
        f"got {ca_cert.subject.rfc4514_string()!r}"
    )

    left = ctx.time_left()
    left = 900.0 if left is None else left
    published = _await_object(s3, bucket, f"crl/{_ca_id(arn)}.crl",
                              min(_CRL_WAIT_S, left - 90))
    revocations = x509.load_der_x509_crl(published)
    assert revocations.signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA256, (
        f"the CRL must be signed ecdsa-with-SHA256, got {revocations.signature_algorithm_oid!r}"
    )
    assert revocations.issuer == ca_cert.subject, (
        f"the CRL issuer must be the CA subject {ca_cert.subject.rfc4514_string()!r}, "
        f"got {revocations.issuer.rfc4514_string()!r}"
    )
    assert revocations.is_signature_valid(key), "the CRL signature does not verify with the CA key"
    assert len(revocations) == 0, f"a CA that revoked nothing published {len(revocations)} entries"
    aki = revocations.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value
    ski = ca_cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
    assert aki.key_identifier == ski.digest, (
        f"the CRL's authority key id {aki.key_identifier.hex()} must match the CA's "
        f"subject key id {ski.digest.hex()}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
