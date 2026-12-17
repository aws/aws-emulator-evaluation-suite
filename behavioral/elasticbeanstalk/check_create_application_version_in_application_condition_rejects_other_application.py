"""create-application-version-in-application-condition-rejects-other-application."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-version-in-application-condition-rejects-other-application"
GROUP = "authorization"
SERVICES = ["elasticbeanstalk"]


def _gone(fn, *not_found: str):
    """Teardown running ``fn``; only the named not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_it


def _drop_role(iam, role_name: str) -> None:
    for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
    iam.delete_role(RoleName=role_name)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {out.get('ApplicationVersion')!r}")


def _labels(eb, app: str) -> set[str]:
    versions = eb.describe_application_versions(ApplicationName=app)["ApplicationVersions"]
    return {v["VersionLabel"] for v in versions}


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.html", "<p>bundle</p>\n")
    return buf.getvalue()


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateApplicationVersion grant on every version ARN but conditioned on InApplication creates
    versions in the named application only; the same request in another application is refused.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.iam.policies.actions.html
    """
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-ebver-")[:63].lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "bundle.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=_bundle())
    ctx.on_cleanup(_gone(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))

    home = ctx.unique_name("sim2real-ebver-home-")[:100]
    elsewhere = ctx.unique_name("sim2real-ebver-else-")[:100]
    for app in (home, elsewhere):
        eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_gone(lambda a=app: eb.delete_application(ApplicationName=a)))

    app_arn = eb.describe_applications(ApplicationNames=[home])["Applications"][0]["ApplicationArn"]
    partition_region = app_arn.split(":application/")[0]
    role_name = ctx.unique_name("sim2real-ebver-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="home-versions", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "elasticbeanstalk:CreateApplicationVersion",
                "Resource": f"{partition_region}:applicationversion/*/*",
                "Condition": {"StringEquals": {"elasticbeanstalk:InApplication": app_arn}},
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
        ],
    }))

    sts = ctx.client("sts")
    backoff = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="eb-home-versions")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 8.0)
    scoped = ctx.client("elasticbeanstalk", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    bundle = {"S3Bucket": bucket, "S3Key": key}

    # The inline policy has no readiness signal: retry the granted create until it is admitted.
    label = ctx.unique_name("v-")[:100]
    deadline = time.monotonic() + 120
    while True:
        try:
            made = scoped.create_application_version(
                ApplicationName=home, VersionLabel=label, SourceBundle=bundle, Process=False)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(_gone(lambda: eb.delete_application_version(ApplicationName=home, VersionLabel=label)))
    assert made["ApplicationVersion"]["ApplicationName"] == home, (
        f"the granted create must land in {home!r}, got {made['ApplicationVersion'].get('ApplicationName')!r}"
    )

    code, message = _refusal(lambda: scoped.create_application_version(
        ApplicationName=elsewhere, VersionLabel=label, SourceBundle=bundle, Process=False))
    denied = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role_name}/eb-home-versions is not authorized "
        f"to perform: elasticbeanstalk:CreateApplicationVersion on resource: "
        f"{partition_region}:applicationversion/{elsewhere}/{label}"
    )
    assert (code, message) == ("AccessDenied", denied), (
        f"a version in an application outside InApplication must be refused; got {code!r}: {message!r}"
    )

    assert label in _labels(eb, home), f"the granted version {label!r} must be listed in {home!r}"
    assert _labels(eb, elsewhere) == set(), (
        f"the refused create must leave {elsewhere!r} without versions, got {sorted(_labels(eb, elsewhere))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
