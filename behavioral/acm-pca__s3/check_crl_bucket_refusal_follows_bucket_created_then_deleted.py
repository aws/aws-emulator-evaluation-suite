"""crl-bucket-refusal-follows-bucket-created-then-deleted."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "crl-bucket-refusal-follows-bucket-created-then-deleted"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

_CODE = "ValidationException"
_ABSENT = "The S3 bucket you provided does not exist."
_UNGRANTED = (
    "The ACM Private CA Service Principal 'acm-pca.amazonaws.com' requires "
    "'s3:GetBucketLocation' permissions for your S3 bucket. Check your S3 bucket permissions "
    "and try again."
)


def _delete_bucket(s3, name: str) -> None:
    """Delete the (empty) bucket the check made; a bucket already gone is done."""
    try:
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _forget_ca(pca, arn: str) -> None:
    """Delete a CA AWS was expected to refuse, after it leaves CREATING."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            status = pca.describe_certificate_authority(
                CertificateAuthorityArn=arn)["CertificateAuthority"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if status != "CREATING":
            pca.delete_certificate_authority(CertificateAuthorityArn=arn,
                                             PermanentDeletionTimeInDays=7)
            return
        time.sleep(2)
    raise AssertionError(f"CA {arn} did not leave CREATING within 60 s")


def _body(bucket: str, cn: str) -> dict:
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA384WITHRSA",
            "Subject": {"CommonName": cn, "Country": "US"},
        },
        "RevocationConfiguration": {"CrlConfiguration": {
            "Enabled": True, "ExpirationInDays": 5, "S3BucketName": bucket,
            "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL",
        }},
        "CertificateAuthorityType": "ROOT",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _refusal(ctx, pca, body: dict) -> tuple[str, str]:
    """(code, message) the create is refused with; a CA made anyway is deleted, then raises."""
    try:
        made = pca.create_certificate_authority(IdempotencyToken=uuid.uuid4().hex, **body)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = made["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _forget_ca(pca, a))
    raise AssertionError("CreateCertificateAuthority was accepted for a CRL bucket that is "
                         "absent or grants the service nothing")


def _refusal_once_changed(ctx, pca, body: dict, stale: tuple[str, str]) -> tuple[str, str]:
    """Re-send while the refusal still reflects the bucket's previous state."""
    seen = stale
    for attempt in range(7):
        seen = _refusal(ctx, pca, body)
        if seen != stale:
            return seen
        time.sleep(min(2 ** attempt, 10))
    return seen


def _head_status(s3, name: str) -> int:
    try:
        return s3.head_bucket(Bucket=name)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return int(exc.response["ResponseMetadata"]["HTTPStatusCode"])


def _cas_named(pca, cn: str) -> list[str]:
    found = []
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for ca in page["CertificateAuthorities"]:
            if ca.get("CertificateAuthorityConfiguration", {}).get(
                    "Subject", {}).get("CommonName") == cn:
                found.append(ca["Status"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CA creation resolves its CRL bucket in S3 on every request: the refusal reads "does not
    exist" before the bucket is created, moves to the missing service grant once it exists, and
    returns to "does not exist" after it is deleted; no CA is ever made.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-pcalive-").lower()[:63].rstrip("-")
    cn = f"{uuid.uuid4().hex[:20]}.live.example.com"
    body = _body(bucket, cn)

    before = _refusal(ctx, pca, body)
    assert before == (_CODE, _ABSENT), (
        f"a CRL bucket not created yet must be refused as absent, got {before!r}"
    )

    params = {"Bucket": bucket}
    # A LocationConstraint is refused in us-east-1 and required in every other Region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    existing = _refusal_once_changed(ctx, pca, body, before)
    assert existing == (_CODE, _UNGRANTED), (
        f"once the bucket exists without a policy the refusal must name the missing "
        f"GetBucketLocation grant, got {existing!r}"
    )
    objects = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert objects == 0, f"the refused request wrote {objects!r} object(s) into the bucket"

    s3.delete_bucket(Bucket=bucket)
    head = _head_status(s3, bucket)
    for _ in range(15):  # a delete can take a moment to reach every S3 front end
        if head == 404:
            break
        time.sleep(2)
        head = _head_status(s3, bucket)
    assert head == 404, f"the deleted bucket must answer HeadBucket 404, got {head!r}"
    after = _refusal_once_changed(ctx, pca, body, existing)
    assert after == (_CODE, _ABSENT), (
        f"after the bucket is deleted the refusal must read absent again, got {after!r}"
    )
    listed = _cas_named(pca, cn)
    assert listed == [], f"refused requests left CA(s) named {cn!r}: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
