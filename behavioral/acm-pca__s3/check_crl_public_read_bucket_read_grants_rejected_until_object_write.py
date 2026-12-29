"""crl-public-read-bucket-read-grants-rejected-until-object-write."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "crl-public-read-bucket-read-grants-rejected-until-object-write"
GROUP = "crl-publication"
SERVICES = ["acm-pca", "s3"]

_CODE = "ValidationException"
_PROBE_FAILED = (
    "Permission error with your S3 bucket. Check that your bucket policy, encryption settings, "
    "S3 Block Public Access settings, and global account permissions are configured correctly. "
    "For more information, check the service documentation."
)


def _missing(action: str) -> tuple[str, str]:
    """The refusal naming the one bucket action the service principal still lacks."""
    return _CODE, (
        f"The ACM Private CA Service Principal 'acm-pca.amazonaws.com' requires '{action}' "
        "permissions for your S3 bucket. Check your S3 bucket permissions and try again."
    )


def _clear_bucket(s3, name: str) -> None:
    """Empty the bucket and delete it; an object written meanwhile triggers another pass."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                found = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if found:
                    s3.delete_objects(Bucket=name, Delete={"Objects": found})
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty":
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"bucket {name!r} could not be emptied in 6 passes")


def _bucket_for(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-pcapubread-").lower()[:63].rstrip("-")
    spec = {"Bucket": name}
    # S3 needs a LocationConstraint outside us-east-1 and refuses one inside it.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda b=name: _clear_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })
    return name


def _allow_reads(ctx, s3, bucket: str, actions: list[str]) -> None:
    """A bucket policy letting this account's Private CA principal run only ``actions``."""
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "PcaBucketReads",
            "Effect": "Allow",
            "Principal": {"Service": "acm-pca.amazonaws.com"},
            "Action": actions,
            "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))


def _remove_ca(pca, arn: str) -> None:
    """Delete a CA the service should have refused, after it leaves CREATING."""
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
    raise AssertionError(f"CA {arn} sat in CREATING for 60 s")


def _create(bucket: str, cn: str) -> dict:
    # S3ObjectAcl is omitted on purpose: its default is PUBLIC_READ.
    return {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "EC_secp384r1",
            "SigningAlgorithm": "SHA384WITHECDSA",
            "Subject": {"CommonName": cn, "Locality": "Anytown"},
        },
        "RevocationConfiguration": {"CrlConfiguration": {
            "Enabled": True, "ExpirationInDays": 6, "S3BucketName": bucket,
        }},
        "CertificateAuthorityType": "ROOT",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _turned_down(ctx, pca, request: dict) -> tuple[str, str]:
    """(code, message) of the refused create; a CA that was made is deleted and the check fails."""
    try:
        result = pca.create_certificate_authority(IdempotencyToken=uuid.uuid4().hex, **request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    arn = result["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _remove_ca(pca, a))
    raise AssertionError("CreateCertificateAuthority was accepted though the bucket grants the "
                         "service no object write")


def _next_refusal(ctx, pca, request: dict, prior: tuple[str, str]) -> tuple[str, str]:
    """Re-send while the refusal is still the one the replaced policy produced."""
    latest = prior
    for attempt in range(7):
        latest = _turned_down(ctx, pca, request)
        if latest != prior:
            return latest
        time.sleep(min(2 ** attempt, 10))
    return latest


def _cas_for(pca, cn: str) -> list[str]:
    matches = []
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for ca in page["CertificateAuthorities"]:
            if ca.get("CertificateAuthorityConfiguration", {}).get(
                    "Subject", {}).get("CommonName") == cn:
                matches.append(ca["Status"])
    return matches


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """For a CRL left at its PUBLIC_READ default, CA creation asks for s3:GetBucketAcl, then
    s3:GetBucketLocation as each is granted in turn, then fails the write probe while the policy
    grants no object write; no refused request leaves a CA or an object.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html
    """
    pca = ctx.client("acm-pca")
    s3 = ctx.client("s3")
    bucket = _bucket_for(ctx, s3)
    cn = f"{uuid.uuid4().hex[:20]}.pubread.example.com"
    request = _create(bucket, cn)

    nothing = _turned_down(ctx, pca, request)
    assert nothing == _missing("s3:GetBucketAcl"), (
        f"an ungranted bucket with a PUBLIC_READ CRL must be refused for GetBucketAcl, "
        f"got {nothing!r}"
    )

    _allow_reads(ctx, s3, bucket, ["s3:GetBucketAcl"])
    acl_only = _next_refusal(ctx, pca, request, nothing)
    assert acl_only == _missing("s3:GetBucketLocation"), (
        f"with GetBucketAcl granted the refusal must move on to GetBucketLocation, "
        f"got {acl_only!r}"
    )

    _allow_reads(ctx, s3, bucket, ["s3:GetBucketAcl", "s3:GetBucketLocation"])
    both_reads = _next_refusal(ctx, pca, request, acl_only)
    assert both_reads == (_CODE, _PROBE_FAILED), (
        f"with both bucket reads granted and no object write the refusal must be the write-probe "
        f"permission error, got {both_reads!r}"
    )

    held = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    assert held == [], f"refused requests must leave the bucket empty, it holds {held!r}"
    made = _cas_for(pca, cn)
    assert made == [], f"refused requests left CA(s) named {cn!r}: {made!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
