"""update-ca-crl-to-bucket-without-service-grant-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ca-crl-to-bucket-without-service-grant-rejected"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

_PRIVATE_PROBE = "acm-pca-permission-test-key-private"
_REFUSAL = (
    "ValidationException",
    "The ACM Private CA Service Principal 'acm-pca.amazonaws.com' requires "
    "'s3:GetBucketLocation' permissions for your S3 bucket. Check your S3 bucket permissions "
    "and try again.",
)


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _assert_ca_arn(ctx, arn: str) -> None:
    """The CA ARN names the caller's Region and account and a UUID certificate-authority id."""
    shape = rf"arn:[^:]+:acm-pca:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    assert re.fullmatch(shape + r":certificate-authority/" + _UUID, arn), (
        "CreateCertificateAuthority must return arn:<partition>:acm-pca:<Region>:<account>:"
        f"certificate-authority/<uuid>; got a {len(arn)}-character value of another shape")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the bucket's objects and then the bucket, with a few passes for late writes."""
    for attempt in range(6):
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        objs = [{"Key": o["Key"]} for page in pages for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty":
                raise
        time.sleep(min(2 ** attempt, 16))
    raise AssertionError(f"bucket {bucket!r} was not empty after 6 delete passes")


def _private_bucket(ctx, s3, label: str) -> str:
    bucket = ctx.unique_name(f"sim2real-xsvc-{label}-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    return bucket


def _admit_private_ca(ctx, s3, bucket: str) -> None:
    """A bucket policy letting this account's Private CA principal place CRLs."""
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "CrlWriter",
            "Effect": "Allow",
            "Principal": {"Service": "acm-pca.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl",
                       "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))


def _crl_of(bucket: str) -> dict:
    return {"CrlConfiguration": {
        "Enabled": True, "ExpirationInDays": 7, "S3BucketName": bucket,
        "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL"}}


def _retry_while_policy_settles(fn):
    """Run ``fn``; a just-written bucket policy may answer ValidationException for a moment."""
    for attempt in range(6):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
        time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def _status(pca, arn: str) -> str:
    return pca.describe_certificate_authority(
        CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]


def _wait_status(pca, arn: str, want: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        now = _status(pca, arn)
        if now == want:
            return
        if now == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"CA reads {now!r}; expected {want!r} within {budget_s:.0f} s")
        time.sleep(2)


def _retire(pca, arn: str) -> None:
    now = _status(pca, arn)
    if now == "DELETED":
        return
    if now == "CREATING":
        _wait_status(pca, arn, "PENDING_CERTIFICATE")
    if now in ("ACTIVE", "DISABLED"):
        change = {"RevocationConfiguration": {"CrlConfiguration": {"Enabled": False}}}
        if now == "ACTIVE":
            change["Status"] = "DISABLED"
        pca.update_certificate_authority(CertificateAuthorityArn=arn, **change)
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    _wait_status(pca, arn, "DELETED", budget_s=60)


def _install_root_cert(pca, arn: str) -> None:
    _wait_status(pca, arn, "PENDING_CERTIFICATE")
    partition = arn.split(":")[1]
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=arn)["Csr"]
    cert_arn = pca.issue_certificate(
        CertificateAuthorityArn=arn, Csr=csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=f"arn:{partition}:acm-pca:::template/RootCACertificate/V1",
        Validity={"Value": 30, "Type": "DAYS"}, IdempotencyToken=uuid.uuid4().hex,
    )["CertificateArn"]
    deadline = time.monotonic() + 90
    while True:
        try:
            pem = pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=cert_arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RequestInProgressException" or (
                    time.monotonic() > deadline):
                raise
        time.sleep(1)
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=arn, Certificate=pem["Certificate"].encode())
    _wait_status(pca, arn, "ACTIVE")


def _refused(fn) -> tuple[str, str]:
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted; it should have been refused: {answer!r}")


def _object_keys(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _stored_bucket(pca, arn: str) -> str:
    return pca.describe_certificate_authority(CertificateAuthorityArn=arn)[
        "CertificateAuthority"]["RevocationConfiguration"]["CrlConfiguration"]["S3BucketName"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving an active CA's CRL to a bucket that does not admit Private CA is refused, keeps the
    old bucket and writes nothing into the new one; after the bucket grants the service the same
    update is accepted and the service places its write probe there.
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    current = _private_bucket(ctx, s3, "crlfrom")
    _admit_private_ca(ctx, s3, current)
    target = _private_bucket(ctx, s3, "crlto")

    ca_arn = _retry_while_policy_settles(lambda: pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048", "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": f"{ctx.unique_name('crlmove-')}.example.com"}},
        RevocationConfiguration=_crl_of(current), CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE", IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))["CertificateAuthorityArn"]
    ctx.on_cleanup(_teardown(lambda a=ca_arn: _retire(pca, a), "ResourceNotFoundException"))
    _assert_ca_arn(ctx, ca_arn)
    _install_root_cert(pca, ca_arn)
    assert _stored_bucket(pca, ca_arn) == current, "the new CA must name its first CRL bucket"

    got = _refused(lambda: pca.update_certificate_authority(
        CertificateAuthorityArn=ca_arn, RevocationConfiguration=_crl_of(target)))
    assert got == _REFUSAL, (
        f"moving the CRL to an ungranted bucket must answer {_REFUSAL!r}, got {got!r}")
    kept = _stored_bucket(pca, ca_arn)
    assert kept == current, f"the refused update changed the CRL bucket to {kept!r}"
    written = _object_keys(s3, target)
    assert written == [], f"the refused update wrote into the ungranted bucket: {written!r}"
    assert _status(pca, ca_arn) == "ACTIVE", "the refused update must leave the CA ACTIVE"

    _admit_private_ca(ctx, s3, target)
    _retry_while_policy_settles(lambda: pca.update_certificate_authority(
        CertificateAuthorityArn=ca_arn, RevocationConfiguration=_crl_of(target)))
    moved = _stored_bucket(pca, ca_arn)
    assert moved == target, f"the accepted update must name the new bucket, CA reads {moved!r}"
    probes = _object_keys(s3, target)
    assert _PRIVATE_PROBE in probes, (
        f"the granted bucket must hold the service's probe {_PRIVATE_PROBE!r}, got {probes!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
