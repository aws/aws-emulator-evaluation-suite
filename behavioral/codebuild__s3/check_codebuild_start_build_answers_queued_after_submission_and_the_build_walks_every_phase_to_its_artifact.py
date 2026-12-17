"""codebuild-start-build-answers-queued-after-submission-and-the-build-walks-every-phase-to-its-artifact."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-start-build-answers-queued-after-submission-and-the-build-walks-every-phase-to-its-artifact"
GROUP = "build-phases"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = "codebuild-phase-walk"
_PHASES = ["SUBMITTED", "QUEUED", "PROVISIONING", "DOWNLOAD_SOURCE", "INSTALL", "PRE_BUILD",
           "BUILD", "POST_BUILD", "UPLOAD_ARTIFACTS", "FINALIZING", "COMPLETED"]


def _undo(fn, *missing):
    """Run ``fn``; only the resource's own not-found codes count as already deleted."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _remove_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role, policy):
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _until_complete(cb, build_id, budget_s):
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if got["buildComplete"]:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"build still in {got['currentPhase']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.4, 8.0)


def _halt(cb, build_id):
    """Stop the build if it still runs and wait for it to end, so its role is deleted after it."""
    try:
        cb.stop_build(id=build_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidInputException", "ResourceNotFoundException"):
            raise
    _until_complete(cb, build_id, 240)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBuild returns once SUBMITTED has succeeded, naming QUEUED as the current phase; the
    build then records every documented phase in order and uploads what its commands wrote.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/view-build-details.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbphase-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the default bucket Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    role = ctx.unique_name("sim2real-xsvc-cbphase-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _remove_role(iam, role, "out"), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="out", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/phases/*"}]}))

    marker = ctx.unique_name("phase-walk-")
    spec = {"version": 0.2,
            "phases": {
                "pre_build": {"commands": [f"printf '%s\\n' pre-{marker} > walk.txt"]},
                "build": {"commands": [f"printf '%s\\n' build-{marker} >> walk.txt"]},
                "post_build": {"commands": [f"printf '%s\\n' post-{marker} >> walk.txt"]}},
            "artifacts": {"files": ["walk.txt"]}}
    project = ctx.unique_name("sim2real-xsvc-cbphase-proj-")
    request = {
        "name": project,
        "source": {"type": "NO_SOURCE", "buildspec": json.dumps(spec)},
        "artifacts": {"type": "S3", "location": bucket, "path": "phases", "name": "/",
                      "namespaceType": "NONE", "packaging": "NONE"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "timeoutInMinutes": 10,
        "tags": [{"key": "sim2real", "value": _LABEL}],
    }
    pause = 2.0
    for attempt in range(10):
        try:
            cb.create_project(**request)
            break
        except ClientError as exc:
            # CodeBuild cannot assume a role whose trust policy has not propagated yet.
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"] \
                    or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_undo(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    started = cb.start_build(projectName=project)["build"]
    build_id = started["id"]
    ctx.on_cleanup(lambda: _halt(cb, build_id))
    assert build_id.startswith(f"{project}:"), f"build id {build_id!r} does not name its project"
    head = [(p["phaseType"], p.get("phaseStatus")) for p in started["phases"]]
    assert head[0] == ("SUBMITTED", "SUCCEEDED"), (
        f"StartBuild's phase list began {head[:1]!r}; expected SUBMITTED already SUCCEEDED")
    assert started["currentPhase"] == "QUEUED", (
        f"StartBuild named current phase {started['currentPhase']!r}, expected 'QUEUED'")
    assert started["buildStatus"] == "IN_PROGRESS", f"StartBuild status {started['buildStatus']!r}"

    left = ctx.time_left()
    final = _until_complete(cb, build_id, 600 if left is None else max(30.0, min(600.0, left - 120)))
    walk = [(p["phaseType"], p.get("phaseStatus")) for p in final["phases"]]
    assert [name for name, _ in walk] == _PHASES, f"phase history was {walk!r}"
    assert all(status == "SUCCEEDED" for _, status in walk[:-1]), f"a phase did not succeed: {walk!r}"
    assert (final["buildStatus"], final["currentPhase"]) == ("SUCCEEDED", "COMPLETED"), (
        f"build ended {final['buildStatus']!r} in {final['currentPhase']!r}")

    body = s3.get_object(Bucket=bucket, Key="phases/walk.txt")["Body"].read().decode()
    expected = f"pre-{marker}\nbuild-{marker}\npost-{marker}\n"
    assert body == expected, f"uploaded artifact holds {body!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
