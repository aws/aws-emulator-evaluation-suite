"""crl-bucket-explicit-deny-of-get-bucket-acl-overrides-its-grant-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "crl-bucket-explicit-deny-of-get-bucket-acl-overrides-its-grant-rejected"
GROUP = "crl-bucket-permissions"
SERVICES = ["acm-pca", "s3"]

_PRINCIPAL = "acm-pca.amazonaws.com"
_NEEDS_ACL = (
    f"The ACM Private CA Service Principal '{_PRINCIPAL}' requires 's3:GetBucketAcl' "
    "permissions for your S3 bucket. Check your S3 bucket permissions and try again."
)
_WRITE_REFUSED = (
    "Permission error with your S3 bucket. Check that your bucket policy, encryption settings, "
    "S3 Block Public Access settings, and global account permissions are configured correctly. "
    "For more information, check the service documentation."
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _authorities_named(pca, common_names) -> list[dict]:
    """Every listed CA whose subject CN is one this run sent, across all pages."""
    found = []
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for ca in page["CertificateAuthorities"]:
            cn = ca.get("CertificateAuthorityConfiguration", {}).get("Subject", {}).get("CommonName")
            if cn in common_names:
                found.append(ca)
    return found


def _retire(pca, common_names) -> None:
    """Delete any CA a wrongly accepted request made, with the shortest restore window."""
    for ca in _authorities_named(pca, common_names):
        arn, status = ca["Arn"], ca["Status"]
        for _ in range(15):
            if status != "CREATING":
                break
            time.sleep(2)
            status = pca.describe_certificate_authority(
                CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]
        if status == "DELETED":
            continue
        if status == "ACTIVE":
            pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
        pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)


def _set_policy(s3, bucket: str, statements: list[dict]) -> None:
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": statements}))


def _create_refused(pca, common_names, bucket: str, acl: str | None) -> tuple[str, str]:
    """(code, message) of a CreateCertificateAuthority naming ``bucket``; success raises."""
    cn = f"{uuid.uuid4().hex[:16]}.pca-crl.example.com"
    common_names.append(cn)
    crl = {"Enabled": True, "S3BucketName": bucket, "ExpirationInDays": 7}
    if acl:
        crl["S3ObjectAcl"] = acl
    try:
        made = pca.create_certificate_authority(
            CertificateAuthorityConfiguration={
                "KeyAlgorithm": "RSA_2048",
                "SigningAlgorithm": "SHA256WITHRSA",
                "Subject": {"CommonName": cn},
            },
            RevocationConfiguration={"CrlConfiguration": crl},
            CertificateAuthorityType="ROOT",
            IdempotencyToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"CreateCertificateAuthority with CRL bucket {bucket!r} (S3ObjectAcl {acl!r}) was "
        f"accepted although the bucket grants no s3:PutObject: {made!r}")


def _refused_past(pca, common_names, bucket, acl, stale: str) -> tuple[str, str]:
    """The refusal once a fresh bucket policy is honoured: re-asks while the prior answer holds."""
    got = _create_refused(pca, common_names, bucket, acl)
    for attempt in range(5):
        if got != ("ValidationException", stale):
            break
        time.sleep(2 ** attempt)  # a new bucket policy can take seconds to reach the service
        got = _create_refused(pca, common_names, bucket, acl)
    return got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny of s3:GetBucketAcl to the service in the CRL bucket policy overrides the
    Allow beside it and refuses CA creation naming s3:GetBucketAcl; dropping only the Deny moves
    the refusal on to the test write.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-crldeny-").lower()[:63].rstrip("-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})

    common_names: list[str] = []
    ctx.on_cleanup(lambda: _retire(pca, common_names))
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    allow = {
        "Sid": "BucketReads", "Effect": "Allow", "Principal": {"Service": _PRINCIPAL},
        "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"], "Resource": bucket_arn,
    }
    deny = {
        "Sid": "NoAclRead", "Effect": "Deny", "Principal": {"Service": _PRINCIPAL},
        "Action": "s3:GetBucketAcl", "Resource": bucket_arn,
    }
    _set_policy(s3, bucket, [allow, deny])
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert sorted(st["Effect"] for st in stored["Statement"]) == ["Allow", "Deny"], (
        f"the bucket must hold the Allow and the Deny before CA creation is asked; got {stored!r}")

    denied = _create_refused(pca, common_names, bucket, None)
    assert denied == ("ValidationException", _NEEDS_ACL), (
        f"the explicit Deny must win over the Allow of s3:GetBucketAcl: expected "
        f"{('ValidationException', _NEEDS_ACL)!r}, got {denied!r}")

    _set_policy(s3, bucket, [allow])
    advanced = _refused_past(pca, common_names, bucket, None, stale=_NEEDS_ACL)
    assert advanced == ("ValidationException", _WRITE_REFUSED), (
        f"with only the Allow left the request must pass the bucket permission checks and fail "
        f"only at the test write (no s3:PutObject): expected "
        f"{('ValidationException', _WRITE_REFUSED)!r}, got {advanced!r}")

    made = _authorities_named(pca, common_names)
    assert made == [], f"refused requests left {len(made)} CA(s) behind: {[c['Status'] for c in made]!r}"
    keys = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in p.get("Contents", [])]
    assert keys == [], f"no permission-test object may remain after a refused create; found {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
