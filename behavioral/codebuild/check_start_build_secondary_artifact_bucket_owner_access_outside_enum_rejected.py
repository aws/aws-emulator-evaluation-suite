"""start-build-secondary-artifact-bucket-owner-access-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-secondary-artifact-bucket-owner-access-outside-enum-rejected"
GROUP = "artifacts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_PAYLOAD = "secondary artifact payload"
_ARTIFACT_ID = "outsecond"
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    keys = [{"Key": o["Key"]} for page in pages for o in page.get("Contents", [])]
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _build_state(cb, build_id: str) -> dict:
    return cb.batch_get_builds(ids=[build_id])["builds"][0]


def _wait_terminal(ctx, cb, build_id: str) -> dict:
    """Poll the build until it reaches a terminal status, within the check's budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 60, 600) if left else 600)
    while True:
        build = _build_state(cb, build_id)
        if build["buildStatus"] in _TERMINAL:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build stayed {build['buildStatus']!r} past its wait")
        time.sleep(2)


def _stop_and_wait(ctx, cb, build_id: str) -> None:
    if _build_state(cb, build_id)["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    _wait_terminal(ctx, cb, build_id)


def _with_role_retry(call):
    """Run ``call``, retrying only while the new service role is not yet assumable."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidInputException" or "assume" not in msg.lower():
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the service role never became assumable by CodeBuild")


def _override(bucket: str, access: str) -> list[dict]:
    return [{
        "type": "S3",
        "location": bucket,
        "artifactIdentifier": _ARTIFACT_ID,
        "name": "bundle",
        "namespaceType": "NONE",
        "packaging": "NONE",
        "encryptionDisabled": False,
        "bucketOwnerAccess": access,
    }]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBuild refuses a secondary artifact bucketOwnerAccess outside NONE, READ_ONLY and FULL
    without starting a build, while FULL starts one that uploads the artifact with that access.
    """
    cb = ctx.client("codebuild")
    raw = ctx.client("codebuild", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-behav-cbart-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    project = ctx.unique_name("sim2real-behav-cbart-")
    role = ctx.unique_name("sim2real-behav-cbart-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"role ARN {role_arn!r}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/codebuild/{project}*"},
        {"Effect": "Allow",
         "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl", "s3:GetBucketLocation",
                    "s3:PutBucketAcl"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="build", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="build"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/codebuild/{project}"))
    buildspec = json.dumps({
        "version": 0.2,
        "phases": {"build": {"commands": [f"printf '{_PAYLOAD}' > payload.txt"]}},
        "artifacts": {"files": ["payload.txt"],
                      "secondary-artifacts": {_ARTIFACT_ID: {"files": ["payload.txt"]}}},
    })
    created = _with_role_retry(lambda: cb.create_project(
        name=project,
        source={"type": "NO_SOURCE", "buildspec": buildspec},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        timeoutInMinutes=10,
        tags=[{"key": "sim2real", "value": CHECK}],
    ))["project"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))
    assert created["arn"] == f"arn:aws:codebuild:{ctx.region}:{ctx.account}:project/{project}", (
        f"project ARN {created['arn']!r}")

    for access in ("WRITE", "full", "Read_Only", ""):
        code, msg = _error(lambda a=access: raw.start_build(
            projectName=project, secondaryArtifactsOverride=_override(bucket, a)))
        assert code == "InvalidInputException", (
            f"bucketOwnerAccess {access!r} refused with {code!r}: {msg!r}")
        assert msg == "Invalid artifacts: BucketOwnerAccess must be NONE, READ_ONLY, or FULL", (
            f"bucketOwnerAccess {access!r} refusal message {msg!r}")
    refused_ids = cb.list_builds_for_project(projectName=project)["ids"]
    assert refused_ids == [], f"the refused StartBuild calls still left {len(refused_ids)} builds behind"

    build = _with_role_retry(lambda: cb.start_build(
        projectName=project, secondaryArtifactsOverride=_override(bucket, "FULL")))["build"]
    build_id = build["id"]
    ctx.on_cleanup(lambda: _stop_and_wait(ctx, cb, build_id))
    assert build_id.startswith(f"{project}:") and len(build_id) == len(project) + 37, (
        f"build id has shape {build_id!r}")

    done = _wait_terminal(ctx, cb, build_id)
    assert done["buildStatus"] == "SUCCEEDED", (
        f"build ended {done['buildStatus']!r} in phase {done.get('currentPhase')!r}")
    secondary = done.get("secondaryArtifacts", [])
    assert len(secondary) == 1, f"build reports {len(secondary)} secondary artifacts: {secondary!r}"
    assert secondary[0].get("artifactIdentifier") == _ARTIFACT_ID, (
        f"secondary artifact identifier {secondary[0].get('artifactIdentifier')!r}")
    assert secondary[0].get("bucketOwnerAccess") == "FULL", (
        f"secondary artifact bucketOwnerAccess {secondary[0].get('bucketOwnerAccess')!r}")
    assert secondary[0].get("location") == f"arn:aws:s3:::{bucket}/bundle", (
        f"secondary artifact location {secondary[0].get('location')!r}")

    body = s3.get_object(Bucket=bucket, Key="bundle/payload.txt")["Body"].read().decode()
    assert body == _PAYLOAD, f"uploaded artifact holds {body!r}, expected {_PAYLOAD!r}"
    ids = cb.list_builds_for_project(projectName=project)["ids"]
    assert ids == [build_id], f"project lists {len(ids)} builds, expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
