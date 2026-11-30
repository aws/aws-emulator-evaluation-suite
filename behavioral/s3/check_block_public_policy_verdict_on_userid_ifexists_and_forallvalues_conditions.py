"""block-public-policy-verdict-on-userid-ifexists-and-forallvalues-conditions."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "block-public-policy-verdict-on-userid-ifexists-and-forallvalues-conditions"
GROUP = "overly-permissive"
SERVICES = ["s3"]

_PACE_S = 2
# The grant reads only a prefix the bucket never holds: an accepted policy exposes nothing.
_EMPTY_PREFIX = "nothing-here/"
_FAKE_VPC = "vpc-0a1b2c3d4e5f60718"

# (variant, condition builder, expected): "accepted" means S3 stores the policy and reports it
# non-public; "refused" means BlockPublicPolicy refuses the PUT.
_VARIANTS = [
    ("userid-role-sessions", lambda role_id, account: {
        "StringLike": {"aws:userid": f"{role_id}:*"}}, "accepted"),
    ("source-account-ifexists", lambda role_id, account: {
        "StringEqualsIfExists": {"aws:SourceAccount": account}}, "refused"),
    ("source-vpc-forallvalues", lambda role_id, account: {
        "ForAllValues:StringEquals": {"aws:SourceVpc": _FAKE_VPC}}, "refused"),
    ("source-account-equals", lambda role_id, account: {
        "StringEquals": {"aws:SourceAccount": account}}, "accepted"),
    ("no-condition", lambda role_id, account: None, "refused"),
]


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """BlockPublicPolicy judges a Principal "*" grant by its condition: a role's `aws:userid`
    `<RoleId>:*` pattern and a fixed `aws:SourceAccount` are non-public and stored, while
    `StringEqualsIfExists`, `ForAllValues` on a single-valued key and no condition are refused.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
    """
    account = ctx.account
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]

    bucket = ctx.unique_name("sim2real-behav-bppverdict-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    time.sleep(_PACE_S)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    time.sleep(_PACE_S)
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    block = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert block.get("BlockPublicPolicy") is True, (
        f"precondition: the bucket's BlockPublicPolicy must read back true, got {block!r}"
    )

    # The role exists only to give the aws:userid pattern a real role id.
    time.sleep(_PACE_S)
    role_name = ctx.unique_name("sim2real-behav-bppverdict-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_id = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["RoleId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_policy(Bucket=bucket),
                             "NoSuchBucket", "NoSuchBucketPolicy"))

    observed = {}
    for variant, condition, _ in _VARIANTS:
        statement = {
            "Sid": "ReadEmptyPrefix", "Effect": "Allow", "Principal": "*",
            "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{_EMPTY_PREFIX}*"}
        cond = condition(role_id, account)
        if cond is not None:
            statement["Condition"] = cond
        doc = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
        time.sleep(_PACE_S)  # pacing between mutating calls
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=doc)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            observed[variant] = (err.get("Code"), _plain(err.get("Message", "")))
            continue
        status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
        observed[variant] = ("stored", {"IsPublic": status.get("IsPublic")})
        time.sleep(_PACE_S)
        s3.delete_bucket_policy(Bucket=bucket)
        _await_no_policy(ctx, s3, bucket)

    refusal = (
        "AccessDenied",
        f"User: {caller_arn} is not authorized to perform: s3:PutBucketPolicy on resource: "
        f"\"arn:aws:s3:::{bucket}\" because public policies are prevented by the "
        f"BlockPublicPolicy setting in S3 Block Public Access.",
    )
    for variant, _, expected in _VARIANTS:
        want = ("stored", {"IsPublic": False}) if expected == "accepted" else refusal
        assert observed[variant] == want, (
            f"variant {variant}: expected {want!r}, got {observed[variant]!r}; "
            f"every variant: {observed!r}"
        )

    # A refused PUT stored nothing: after the last variant the bucket holds no policy at all.
    left = _policy_or_none(s3, bucket)
    assert left is None, f"the bucket must hold no policy after the variants, got {left!r}"
    # No object was ever written, so even a stored grant had nothing to read.
    listed = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert listed == 0, f"the bucket must stay empty, ListObjectsV2 KeyCount={listed!r}"


def _policy_or_none(s3, bucket):
    try:
        return s3.get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return None
        raise


def _await_no_policy(ctx, s3, bucket):
    """Bounded read-after-delete poll: the next variant starts from a bucket with no policy."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(1.0, min(60.0, left - 5.0))
    deadline = time.monotonic() + cap
    while True:
        last = _policy_or_none(s3, bucket)
        if last is None:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the deleted bucket policy still reads back after {cap}s: {last!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        time.sleep(_PACE_S)  # pacing between mutating calls
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
