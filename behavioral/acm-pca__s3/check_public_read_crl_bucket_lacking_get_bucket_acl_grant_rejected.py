"""public-read-crl-bucket-lacking-get-bucket-acl-grant-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "public-read-crl-bucket-lacking-get-bucket-acl-grant-rejected"
GROUP = "crl-bucket-permissions"
SERVICES = ["acm-pca", "s3"]

_PRINCIPAL = "acm-pca.amazonaws.com"
_NEEDS_ACL = (
    f"The ACM Private CA Service Principal '{_PRINCIPAL}' requires 's3:GetBucketAcl' "
    "permissions for your S3 bucket. Check your S3 bucket permissions and try again."
)
_NEEDS_LOCATION = (
    f"The ACM Private CA Service Principal '{_PRINCIPAL}' requires 's3:GetBucketLocation' "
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PUBLIC_READ CRL bucket granting the service only s3:GetBucketLocation is refused naming
    s3:GetBucketAcl, while the same bucket with BUCKET_OWNER_FULL_CONTROL passes that check.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-crlacl-").lower()[:63].rstrip("-")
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

    _set_policy(s3, bucket, [{
        "Sid": "LocationOnly",
        "Effect": "Allow",
        "Principal": {"Service": _PRINCIPAL},
        "Action": "s3:GetBucketLocation",
        "Resource": f"arn:{partition}:s3:::{bucket}",
    }])

    # Positive neighbour: the private ACL needs no s3:GetBucketAcl, so with GetBucketLocation
    # granted it gets through to the test write, which the missing s3:PutObject refuses.
    private = _refused_past(pca, common_names, bucket, "BUCKET_OWNER_FULL_CONTROL",
                            stale=_NEEDS_LOCATION)
    assert private == ("ValidationException", _WRITE_REFUSED), (
        f"with s3:GetBucketLocation granted, a BUCKET_OWNER_FULL_CONTROL CRL must pass the bucket "
        f"permission checks and fail only at the test write {_WRITE_REFUSED!r}; got {private!r}")

    public = _create_refused(pca, common_names, bucket, None)
    assert public == ("ValidationException", _NEEDS_ACL), (
        f"the default PUBLIC_READ CRL ACL needs s3:GetBucketAcl, which the bucket does not grant: "
        f"expected {('ValidationException', _NEEDS_ACL)!r}, got {public!r}")

    explicit = _create_refused(pca, common_names, bucket, "PUBLIC_READ")
    assert explicit == public, (
        f"an explicit PUBLIC_READ must be refused exactly as the default one {public!r}; "
        f"got {explicit!r}")

    made = _authorities_named(pca, common_names)
    assert made == [], f"refused requests left {len(made)} CA(s) behind: {[c['Status'] for c in made]!r}"
    keys = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in p.get("Contents", [])]
    assert keys == [], f"no permission-test object may remain after a refused create; found {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
