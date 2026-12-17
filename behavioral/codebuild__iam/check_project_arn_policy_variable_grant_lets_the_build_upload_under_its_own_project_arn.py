"""project-arn-policy-variable-grant-lets-the-build-upload-under-its-own-project-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-arn-policy-variable-grant-lets-the-build-upload-under-its-own-project-arn"
GROUP = "condition-keys"
SERVICES = ["codebuild", "iam"]

_LABEL = "codebuild-projectarn-variable"
_IMAGE = "aws/codebuild/standard:7.0"


def _guard(undo, *gone_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _halt_build(cb, holder: dict) -> None:
    """Stop the build if it is still running, then wait until CodeBuild reports it complete."""
    if not holder.get("id"):
        return
    build = cb.batch_get_builds(ids=[holder["id"]])["builds"][0]
    if not build.get("buildComplete"):
        try:
            cb.stop_build(id=holder["id"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
    deadline = time.monotonic() + 45
    while True:
        if cb.batch_get_builds(ids=[holder["id"]])["builds"][0].get("buildComplete"):
            return
        if time.monotonic() > deadline:
            raise AssertionError("build did not reach a complete state within 45 s of StopBuild")
        time.sleep(2)


def _wait_complete(cb, build_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build.get("buildComplete"):
            return build
        if time.monotonic() > deadline:
            raise AssertionError(
                f"build still {build.get('currentPhase')!r} after {budget_s:.0f} s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A service role whose only S3 write grant is the ${codebuild:projectArn} prefix lets the
    build upload its artifact there: CodeBuild resolves the variable to the building project.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/permissions-conditionkeys-variables.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbvar-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guard(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    role = ctx.unique_name("sim2real-xsvc-cbvar-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: _drop_role(iam, role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/${{codebuild:projectArn}}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="upload-own-prefix",
                        PolicyDocument=json.dumps(grant))

    token = ctx.unique_name("payload-")
    buildspec = (
        "version: 0.2\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        f"      - printf '%s' '{token}' > result.txt\n"
        "artifacts:\n"
        "  files:\n"
        "    - result.txt\n"
    )
    name = ctx.unique_name("sim2real-xsvc-cbvar-proj-")
    project = None
    for attempt in range(10):
        try:
            project = cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": buildspec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                timeoutInMinutes=5,
                tags=[{"key": "sim2real", "value": _LABEL}],
            )["project"]
            break
        except ClientError as exc:
            # A just-created role can be refused as not assumable until IAM propagates.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guard(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    project_arn = project["arn"]

    holder: dict = {}
    ctx.on_cleanup(lambda: _halt_build(cb, holder))
    started = cb.start_build(
        projectName=name,
        artifactsOverride={"type": "S3", "location": bucket, "path": project_arn,
                           "name": "bundle", "packaging": "NONE", "namespaceType": "NONE"},
    )["build"]
    holder["id"] = started["id"]
    build = _wait_complete(cb, started["id"], min(600.0, (ctx.time_left() or 900.0) - 90))
    phases = [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the upload is allowed only under the project ARN prefix, so a resolved "
        f"variable lets the build succeed; got {build['buildStatus']!r}, phases {phases!r}"
    )

    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    expected_key = f"{project_arn}/bundle/result.txt"
    assert keys == [expected_key], (
        f"bucket holds {len(keys)} object(s) {keys!r}; expected only the artifact under "
        f"the project ARN prefix"
    )
    body = s3.get_object(Bucket=bucket, Key=expected_key)["Body"].read().decode()
    assert body == token, f"uploaded artifact holds {body!r}, expected the build's {token!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
