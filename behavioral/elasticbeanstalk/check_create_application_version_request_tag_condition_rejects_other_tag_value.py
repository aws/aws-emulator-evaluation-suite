"""create-application-version-request-tag-condition-rejects-other-tag-value."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-version-request-tag-condition-rejects-other-tag-value"
GROUP = "authorization"
SERVICES = ["elasticbeanstalk"]

_TIER_KEY = "sim2real-tier"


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


def _denied(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the create succeeded: {out.get('ApplicationVersion')!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateApplicationVersion grant conditioned on aws:RequestTag admits a create tagged with the
    granted value and refuses the same create tagged with another value, which leaves no version.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.iam.policies.actions.html
    """
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    tier = ctx.unique_name("blue")

    bucket = ctx.unique_name("sim2real-ebreqtag-")[:63].lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app/readme.txt", "tagged bundle\n")
    s3.put_object(Bucket=bucket, Key="source.zip", Body=archive.getvalue())
    ctx.on_cleanup(_gone(lambda: s3.delete_object(Bucket=bucket, Key="source.zip"), "NoSuchBucket"))

    app = ctx.unique_name("sim2real-ebreqtag-")[:100]
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: eb.delete_application(ApplicationName=app)))
    app_arn = eb.describe_applications(ApplicationNames=[app])["Applications"][0]["ApplicationArn"]
    version_arn_base = app_arn.replace(":application/", ":applicationversion/", 1)

    role = ctx.unique_name("sim2real-ebreqtag-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="tier-tagged-versions", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["elasticbeanstalk:CreateApplicationVersion", "elasticbeanstalk:AddTags"],
                "Resource": f"{version_arn_base}/*",
                "Condition": {"StringEquals": {f"aws:RequestTag/{_TIER_KEY}": tier}},
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
        ],
    }))

    sts = ctx.client("sts")
    step = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="eb-tier-versions")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(step)
            step = min(step * 2, 8.0)
    scoped = ctx.client("elasticbeanstalk", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    bundle = {"S3Bucket": bucket, "S3Key": "source.zip"}

    def create(label: str, value: str):
        return scoped.create_application_version(
            ApplicationName=app, VersionLabel=label, SourceBundle=bundle, Process=False,
            Tags=[{"Key": _TIER_KEY, "Value": value}],
        )

    # The inline policy has no readiness signal: retry the granted create until it is admitted.
    kept = ctx.unique_name("kept-")[:100]
    deadline = time.monotonic() + 120
    while True:
        try:
            made = create(kept, tier)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(_gone(lambda: eb.delete_application_version(ApplicationName=app, VersionLabel=kept)))
    assert made["ApplicationVersion"]["VersionLabel"] == kept, (
        f"the create tagged {_TIER_KEY}={tier!r} must be admitted as {kept!r}, got {made['ApplicationVersion']!r}"
    )

    refused = ctx.unique_name("refused-")[:100]
    code, message = _denied(lambda: create(refused, tier + "-other"))
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/eb-tier-versions is not authorized to "
        f"perform: elasticbeanstalk:CreateApplicationVersion on resource: {version_arn_base}/{refused}"
    )
    assert (code, message) == ("AccessDenied", expected), (
        f"a create tagged with another {_TIER_KEY} value must be refused; got {code!r}: {message!r}"
    )

    labels = {v["VersionLabel"] for v in eb.describe_application_versions(ApplicationName=app)["ApplicationVersions"]}
    assert labels == {kept}, f"only the admitted version {kept!r} may exist, the application holds {sorted(labels)!r}"
    tags_on_kept = eb.list_tags_for_resource(ResourceArn=made["ApplicationVersion"]["ApplicationVersionArn"])
    tier_tags = [t["Value"] for t in tags_on_kept["ResourceTags"] if t["Key"] == _TIER_KEY]
    assert tier_tags == [tier], f"the admitted version must carry {_TIER_KEY}={tier!r}, carries {tier_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
