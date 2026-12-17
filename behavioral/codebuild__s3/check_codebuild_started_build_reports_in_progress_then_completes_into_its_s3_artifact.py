"""codebuild-started-build-reports-in-progress-then-completes-into-its-s3-artifact."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-started-build-reports-in-progress-then-completes-into-its-s3-artifact"
GROUP = "build-lifecycle"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = {"key": "sim2real", "value": "codebuild-start-state"}
_BUILD_BUDGET_S = 600
_SETUP_BUDGET_S = 120
_STATUSES = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "IN_PROGRESS", "STOPPED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-cbstart-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "1"}]})
    return bucket


def _drop_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _make_role(ctx, iam, bucket: str) -> str:
    role = ctx.unique_name("sim2real-xsvc-cbstart-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "1"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetObject", "s3:GetBucketAcl", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="artifact-writer",
                        PolicyDocument=json.dumps(grant))
    return arn


def _make_project(ctx, cb, spec: dict) -> str:
    """CreateProject, retried while the new role's trust is not yet visible to CodeBuild."""
    deadline = time.monotonic() + _cap(ctx, _SETUP_BUDGET_S)
    for attempt in range(10):
        try:
            name = cb.create_project(**spec)["project"]["name"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    return name


def _stop_and_drain(cb, holder: dict) -> None:
    """Stop a build still running and wait until it is complete, so its role outlives it."""
    if not holder.get("id"):
        return
    build = cb.batch_get_builds(ids=[holder["id"]])["builds"][0]
    if not build["buildComplete"]:
        try:
            cb.stop_build(id=holder["id"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
    deadline = time.monotonic() + 240
    while not cb.batch_get_builds(ids=[holder["id"]])["builds"][0]["buildComplete"]:
        if time.monotonic() > deadline:
            raise AssertionError("a stopped build never reported buildComplete")
        time.sleep(2)


def _settle(ctx, cb, build_id: str) -> dict:
    """Poll BatchGetBuilds until buildComplete, backing off from 2 s; raise at the deadline."""
    deadline = time.monotonic() + _cap(ctx, _BUILD_BUDGET_S)
    pause = 2.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build stayed {build['buildStatus']!r} past the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartBuild answers a build status whose buildComplete is false only while IN_PROGRESS;
    the build then ends SUCCEEDED with every phase done and its S3 artifact holding the value
    it was handed.
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_role(ctx, iam, bucket)
    project = _make_project(ctx, cb, {
        "name": ctx.unique_name("sim2real-xsvc-cbstart-"),
        "source": {"type": "NO_SOURCE", "buildspec": (
            "version: 0.2\n"
            "phases:\n"
            "  build:\n"
            "    commands:\n"
            "      - mkdir -p out\n"
            "      - printf '%s' \"$STAMP\" > out/stamp.txt\n"
            "artifacts:\n"
            "  files:\n"
            "    - stamp.txt\n"
            "  base-directory: out\n")},
        "artifacts": {"type": "S3", "location": bucket, "path": "runs", "name": "bundle",
                      "packaging": "NONE", "namespaceType": "BUILD_ID"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "timeoutInMinutes": 10,
        "tags": [_LABEL],
    })

    stamp = ctx.unique_name("stamp-")
    holder: dict = {}
    ctx.on_cleanup(lambda: _stop_and_drain(cb, holder))
    started = cb.start_build(projectName=project, environmentVariablesOverride=[
        {"name": "STAMP", "value": stamp, "type": "PLAINTEXT"}])["build"]
    holder["id"] = started["id"]
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", started["id"]), (
        f"build id {started['id']!r} is not '<project>:<uuid>'")
    first = (started["buildStatus"], started["buildComplete"])
    assert first[0] in _STATUSES and isinstance(first[1], bool), (
        f"StartBuild answered (buildStatus, buildComplete) = {first!r}")
    assert first[1] == (first[0] != "IN_PROGRESS"), (
        f"StartBuild answered buildComplete {first[1]!r} beside buildStatus {first[0]!r}")

    final = _settle(ctx, cb, started["id"])
    phases = [(p["phaseType"], p.get("phaseStatus")) for p in final.get("phases", [])]
    assert (final["buildStatus"], final["currentPhase"]) == ("SUCCEEDED", "COMPLETED"), (
        f"build ended {final['buildStatus']!r} in {final['currentPhase']!r}; phases {phases!r}")
    failed = [p for p in phases if p[1] not in (None, "SUCCEEDED")]
    assert not failed, f"phases that did not succeed: {failed!r}"
    assert phases[-1] == ("COMPLETED", None), f"last phase was {phases[-1]!r}"

    uuid = started["id"].split(":", 1)[1]
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    assert keys == [f"runs/{uuid}/bundle/stamp.txt"], (
        f"bucket holds {keys!r}, expected the one artifact under runs/<build uuid>/bundle/")
    body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read().decode()
    assert body == stamp, f"artifact holds {body!r}, the build was handed {stamp!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
