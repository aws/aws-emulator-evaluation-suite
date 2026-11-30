"""block-public-policy-refuses-a-wildcard-source-vpc-bucket-grant-but-admits-it-as-an-identity-policy."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = (
    "block-public-policy-refuses-a-wildcard-source-vpc-bucket-grant-but-admits-it-as-an-identity-policy"
)
GROUP = "policy-validation"
SERVICES = ["iam", "s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Principal "*" grant with a fixed aws:SourceVpc is accepted by BlockPublicPolicy; the same
    grant with a wildcard SourceVpc is public and refused, leaving the fixed grant in place. The
    identical wildcard grant is admitted unchanged as an identity policy, which the block exempts.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _make_bucket(ctx, s3, "sim2real-bpp-")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]

    def _vpc_grant(operator: str, vpc: str) -> dict:
        return {"Version": "2012-10-17", "Statement": [{
            "Sid": "VpcRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*", "Condition": {operator: {"aws:SourceVpc": vpc}}}]}

    narrow_grant = _vpc_grant("StringEquals", "vpc-1a2b3c4d")
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(narrow_grant))
    stored_narrow = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored_narrow == narrow_grant, (
        f"a grant scoped to one fixed aws:SourceVpc is not public and BlockPublicPolicy must accept "
        f"it; got {stored_narrow!r}"
    )

    condition = {"StringLike": {"aws:SourceVpc": "vpc-*"}}
    resource_grant = _vpc_grant("StringLike", "vpc-*")
    got = _error(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(resource_grant)))
    want = ("AccessDenied",
            f"User: {caller_arn} is not authorized to perform: s3:PutBucketPolicy on resource: "
            f"\"arn:aws:s3:::{bucket}\" because public policies are prevented by the "
            f"BlockPublicPolicy setting in S3 Block Public Access.")
    assert got == want, (
        f"a wildcard-valued aws:SourceVpc condition leaves the grant public and must be refused "
        f"{want!r}; got {got!r}"
    )
    stored_after = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert stored_after == narrow_grant, (
        f"the refused public grant must leave the earlier fixed-VPC policy unchanged; "
        f"got {stored_after!r}"
    )

    user = _make_user(ctx, iam, "sim2real-bpp-")
    identity_grant = {"Version": "2012-10-17", "Statement": [{
        "Sid": "VpcRead", "Effect": "Allow", "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*", "Condition": condition}]}
    iam.put_user_policy(UserName=user, PolicyName="vpc-read",
                         PolicyDocument=json.dumps(identity_grant))
    stored = iam.get_user_policy(UserName=user, PolicyName="vpc-read")["PolicyDocument"]
    assert stored == identity_grant, (
        f"the identical wildcard-conditioned grant, carried as an identity policy, must be stored "
        f"verbatim -- BlockPublicPolicy classifies only resource policies; got {stored!r}"
    )


# ===== helpers =====

_TAGS = [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real", "Value": CHECK}]


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"real AWS refuses this call, but it succeeded and returned {result!r}")


def _make_bucket(ctx, s3, prefix: str, *, versioned: bool = False) -> str:
    """A tagged bucket with every Block Public Access flag on; its teardown is registered at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_user(ctx, iam, prefix: str) -> str:
    """A tagged IAM user with no identity policy at creation; its teardown is registered at once."""
    name = ctx.unique_name(prefix)
    iam.create_user(UserName=name, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_user(iam, name))
    return name


def _delete_user(iam, name: str) -> None:
    """Teardown: drop the inline policy this check attaches, then the user."""
    try:
        for policy in iam.list_user_policies(UserName=name)["PolicyNames"]:
            iam.delete_user_policy(UserName=name, PolicyName=policy)
        iam.delete_user(UserName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
