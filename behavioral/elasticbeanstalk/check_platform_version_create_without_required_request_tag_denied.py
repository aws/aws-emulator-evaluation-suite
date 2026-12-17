"""platform-version-create-without-required-request-tag-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "platform-version-create-without-required-request-tag-denied"
GROUP = "authorization"
SERVICES = ["elasticbeanstalk"]

_TAG_KEY = "sim2real-cost-center"
_TAG_VALUE = "platform-team"


def _gone(fn, *codes):
    """A cleanup running ``fn``; only the listed not-found codes count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _delete_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _role_client(ctx, sts, role_arn):
    """An Elastic Beanstalk client signed by the assumed role; retried while its trust propagates."""
    failure = None
    for attempt in range(10):
        try:
            cred = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-plat")["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            failure = exc
            time.sleep(min(2 ** attempt, 10))
            continue
        return ctx.client("elasticbeanstalk", creds={
            "aws_access_key_id": cred["AccessKeyId"],
            "aws_secret_access_key": cred["SecretAccessKey"],
            "aws_session_token": cred["SessionToken"],
        })
    raise AssertionError(f"the role could not be assumed: {failure}")


def _attempt(ctx, eb, client, **kwargs):
    """(code, message) of a refused CreatePlatformVersion; an accepted one is deleted and fails."""
    try:
        made = client.create_platform_version(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    arn = made["PlatformSummary"]["PlatformArn"]
    ctx.on_cleanup(_gone(lambda: eb.delete_platform_version(PlatformArn=arn), "InvalidParameterValue"))
    raise AssertionError(f"CreatePlatformVersion was accepted: {made['PlatformSummary']!r}")


def _platforms_named(eb, name) -> list:
    return eb.list_platform_versions(
        Filters=[{"Type": "PlatformName", "Operator": "=", "Values": [name]}]
    )["PlatformSummaryList"]


# The bundle key is never uploaded, so an authorized request stops at the bundle download.
@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control",
      "resource:account-singleton:elasticbeanstalk-custom-platform-quota")
def run(ctx) -> None:
    """A policy allowing CreatePlatformVersion only with an aws:RequestTag value refuses the
    untagged request at authorization, while the tagged one passes it and reaches the bundle check.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.iam.policies.actions.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-ebplat-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: _delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "eb-plat"}]})
    key = "bundles/absent-platform.zip"

    role = ctx.unique_name("sim2real-ebplat-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "eb-plat"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="tag-on-create", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }, {
            "Effect": "Allow",
            "Action": ["elasticbeanstalk:CreatePlatformVersion", "elasticbeanstalk:AddTags"],
            "Resource": f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}:platform/*",
            "Condition": {"StringEquals": {f"aws:RequestTag/{_TAG_KEY}": _TAG_VALUE}},
        }],
    }))
    builder = _role_client(ctx, sts, role_arn)

    name = ctx.unique_name("sim2real-plat-")
    request = {
        "PlatformName": name,
        "PlatformVersion": "1.0.0",
        "PlatformDefinitionBundle": {"S3Bucket": bucket, "S3Key": key},
    }
    tagged = dict(request, Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}])

    # Positive control: the tagged request clears authorization (retried while the policy
    # propagates) and is refused only for the bundle the check never uploaded.
    passed = None
    for attempt in range(10):
        passed = _attempt(ctx, eb, builder, **tagged)
        if passed[0] != "AccessDenied":
            break
        time.sleep(min(2 ** attempt, 10))
    missing = (
        f"Unable to download from S3 location (Bucket: {bucket}  Key: {key}). Reason: Not Found"
    )
    assert passed == ("InvalidParameterValue", missing), (
        f"the tagged request was answered {passed!r}"
    )

    got = _attempt(ctx, eb, builder, **request)
    denied = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/sim2real-plat is not authorized to "
        f"perform: elasticbeanstalk:CreatePlatformVersion on resource: "
        f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}:platform/{name}/1.0.0"
    )
    assert got == ("AccessDenied", denied), (
        f"the request without the required tag was answered {got!r}"
    )

    wrong = _attempt(ctx, eb, builder, **dict(request, Tags=[{"Key": _TAG_KEY, "Value": "other"}]))
    assert wrong == got, f"a tag with another value was answered {wrong!r}, not like the untagged {got!r}"

    leaked = _platforms_named(eb, name)
    assert leaked == [], f"{len(leaked)} platform version(s) exist under the refused name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
