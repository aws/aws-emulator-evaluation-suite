"""s3-artifact-namespace-defaults-to-none-and-omits-the-build-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-artifact-namespace-defaults-to-none-and-omits-the-build-id"
GROUP = "artifacts"
SERVICES = ["codebuild"]

_LABEL = "codebuild-artifact-namespace-default"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_ASSUME_REFUSED = (
    "CodeBuild is not authorized to perform: sts:AssumeRole on service role. Please verify that: "
    "1) The provided service role exists, 2) The role name is case-sensitive and matches exactly, "
    "and 3) The role has the necessary trust policy configured."
)


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object, then the bucket; a late upload from a stopped build is retried."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _wait_complete(cb, build_ids: list, cap: float) -> dict:
    """Poll BatchGetBuilds until every build is complete; returns them by id."""
    deadline = time.monotonic() + cap
    while True:
        builds = {b["id"]: b for b in cb.batch_get_builds(ids=build_ids)["builds"]}
        if len(builds) == len(build_ids) and all(b.get("buildComplete") for b in builds.values()):
            return builds
        if time.monotonic() > deadline:
            raise AssertionError(
                f"builds not complete in {cap:.0f}s: "
                f"{sorted(b['buildStatus'] for b in builds.values())!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An S3 artifact with no namespaceType is stored as NONE and lands at path/name with no
    build id, while a build overriding it to BUILD_ID lands under path/<build id>/name.
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cb-ns-").lower()
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    role = ctx.unique_name("sim2real-cb-ns-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="artifact-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject"],
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:{partition}:s3:::{bucket}"}]}))
    # fixed-wait: IAM exposes no signal that a new inline policy is in force for the build.
    time.sleep(10)

    name = ctx.unique_name("sim2real-cb-ns-")
    artifacts = {"type": "S3", "location": bucket, "path": "drop", "name": "bundle.zip",
                 "packaging": "ZIP"}
    spec = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": json.dumps({
            "version": 0.2,
            "phases": {"build": {"commands": ["printf 'namespace probe' > payload.txt"]}},
            "artifacts": {"files": ["payload.txt"]}})},
        "artifacts": artifacts,
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        "serviceRole": role_arn,
        "timeoutInMinutes": 10,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _LABEL}],
    }
    for attempt in range(10):
        try:
            cb.create_project(**spec)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidInputException", _ASSUME_REFUSED):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    stored = cb.batch_get_projects(names=[name])["projects"][0]["artifacts"]
    assert stored.get("namespaceType") == "NONE", (
        f"a project created without namespaceType stored artifacts {stored!r}"
    )

    plain = cb.start_build(projectName=name)["build"]["id"]
    ctx.on_cleanup(_gone(lambda: cb.stop_build(id=plain), "ResourceNotFoundException"))
    named = cb.start_build(projectName=name,
                           artifactsOverride={**artifacts, "namespaceType": "BUILD_ID"})["build"]["id"]
    ctx.on_cleanup(_gone(lambda: cb.stop_build(id=named), "ResourceNotFoundException"))
    for build_id in (plain, named):
        assert re.fullmatch(rf"{re.escape(name)}:[0-9a-f-]{{36}}", build_id), (
            f"a build id is not <project>:<uuid>: {build_id!r}"
        )

    left = ctx.time_left()
    builds = _wait_complete(cb, [plain, named],
                            480.0 if left is None else max(5.0, min(480.0, left - 90.0)))
    statuses = {k: b["buildStatus"] for k, b in builds.items()}
    assert set(statuses.values()) == {"SUCCEEDED"}, f"build outcomes were {statuses!r}"

    plain_at = builds[plain]["artifacts"].get("location")
    assert plain_at == f"arn:{partition}:s3:::{bucket}/drop/bundle.zip", (
        f"the default-namespace artifact was stored at {plain_at!r}"
    )
    named_at = builds[named]["artifacts"].get("location")
    build_uuid = named.split(":", 1)[1]
    assert named_at == f"arn:{partition}:s3:::{bucket}/drop/{build_uuid}/bundle.zip", (
        f"the BUILD_ID-namespace artifact was stored at {named_at!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
