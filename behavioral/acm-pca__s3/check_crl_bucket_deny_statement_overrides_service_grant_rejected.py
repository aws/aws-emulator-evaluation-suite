"""crl-bucket-deny-statement-overrides-service-grant-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "crl-bucket-deny-statement-overrides-service-grant-rejected"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

_CODE = "ValidationException"
_LOCATION_REFUSED = (
    "The ACM Private CA Service Principal 'acm-pca.amazonaws.com' requires "
    "'s3:GetBucketLocation' permissions for your S3 bucket. Check your S3 bucket permissions "
    "and try again."
)
_WRITE_REFUSED = (
    "Permission error with your S3 bucket. Check that your bucket policy, encryption settings, "
    "S3 Block Public Access settings, and global account permissions are configured correctly. "
    "For more information, check the service documentation."
)
_GRANTED = ["s3:GetBucketLocation", "s3:GetBucketAcl", "s3:PutObject", "s3:PutObjectAcl"]


def _remove_bucket(s3, name: str) -> None:
    """Delete every object and then the bucket, with a few passes for a write landing late."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if batch:
                    s3.delete_objects(Bucket=name, Delete={"Objects": batch})
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty":
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"bucket {name!r} was still not empty after 6 passes")


def _new_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-pcadeny-").lower()[:63].rstrip("-")
    params = {"Bucket": name}
    # S3 refuses a us-east-1 LocationConstraint and needs one in every other Region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    return name


def _grant_all_but(ctx, s3, bucket: str, denied: str) -> None:
    """Grant the service every CRL action, beside a Deny of ``denied`` for the same principal."""
    resources = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]
    principal = {"Service": "acm-pca.amazonaws.com"}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "PcaWrite", "Effect": "Allow", "Principal": principal, "Action": _GRANTED,
             "Resource": resources,
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
            {"Sid": "PcaDeny", "Effect": "Deny", "Principal": principal, "Action": denied,
             "Resource": resources},
        ],
    }))


def _drop_ca(pca, arn: str) -> None:
    """Delete a CA AWS should have refused, once it has left CREATING."""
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
    raise AssertionError(f"CA {arn} was still CREATING after 60 s")


def _ca_request(bucket: str, cn: str) -> dict:
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": cn, "Organization": "Example Org"},
        },
        "RevocationConfiguration": {"CrlConfiguration": {
            "Enabled": True, "ExpirationInDays": 2, "S3BucketName": bucket,
            "S3ObjectAcl": "BUCKET_OWNER_FULL_CONTROL",
        }},
        "CertificateAuthorityType": "ROOT",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _rejection(ctx, pca, body: dict) -> tuple[str, str]:
    """(code, message) of the refused create; an accepted one is deleted and fails the check."""
    try:
        out = pca.create_certificate_authority(IdempotencyToken=uuid.uuid4().hex, **body)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = out["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _drop_ca(pca, a))
    raise AssertionError("CreateCertificateAuthority was accepted although the bucket policy "
                         "denies the service a CRL action")


def _settled_rejection(ctx, pca, body: dict, previous: tuple[str, str]) -> tuple[str, str]:
    """Re-send while the refusal still reflects the policy just replaced."""
    seen = previous
    for attempt in range(7):
        seen = _rejection(ctx, pca, body)
        if seen != previous:
            return seen
        time.sleep(min(2 ** attempt, 10))
    return seen


def _stored_effects(s3, bucket: str) -> list[str]:
    """The sorted statement effects of the bucket's policy, once a just-written one reads back."""
    for attempt in range(7):
        try:
            doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
            return sorted(st["Effect"] for st in doc["Statement"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucketPolicy" or attempt == 6:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the bucket policy never read back")


def _objects(s3, bucket: str) -> list[str]:
    return [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]


def _cas_with(pca, cn: str) -> list[str]:
    hits = []
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for ca in page["CertificateAuthorities"]:
            if ca.get("CertificateAuthorityConfiguration", {}).get(
                    "Subject", {}).get("CommonName") == cn:
                hits.append(ca["Status"])
    return hits


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit bucket-policy Deny beats the service's Allow at CA creation: denying PutObject
    fails the write probe and denying GetBucketLocation fails the location check, each with its
    own ValidationException, and neither leaves a CA or a probe object.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3)
    cn = f"{uuid.uuid4().hex[:20]}.deny.example.com"
    body = _ca_request(bucket, cn)

    bare = _rejection(ctx, pca, body)
    assert bare == (_CODE, _LOCATION_REFUSED), (
        f"a bucket with no policy must be refused at the location check, got {bare!r}"
    )

    _grant_all_but(ctx, s3, bucket, "s3:PutObject")
    effects = _stored_effects(s3, bucket)
    assert effects == ["Allow", "Deny"], f"the stored policy holds effects {effects!r}"
    write_denied = _settled_rejection(ctx, pca, body, bare)
    assert write_denied == (_CODE, _WRITE_REFUSED), (
        f"an Allow of every CRL action beside a Deny of PutObject must fail the write probe, "
        f"got {write_denied!r}"
    )

    _grant_all_but(ctx, s3, bucket, "s3:GetBucketLocation")
    location_denied = _settled_rejection(ctx, pca, body, write_denied)
    assert location_denied == (_CODE, _LOCATION_REFUSED), (
        f"the same Allow beside a Deny of GetBucketLocation must fail the location check, "
        f"got {location_denied!r}"
    )

    left = _objects(s3, bucket)
    assert left == [], f"refused requests must leave the bucket empty, it holds {left!r}"
    listed = _cas_with(pca, cn)
    assert listed == [], f"refused requests left CA(s) named {cn!r}: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
