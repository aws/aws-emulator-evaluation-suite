"""codebuild-start-build-idempotency-token-over-64-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-start-build-idempotency-token-over-64-characters-rejected"
GROUP = "idempotency"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = {"key": "sim2real", "value": "cbidem"}
_BUILD_BUDGET_S = 600
_SETUP_BUDGET_S = 120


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
    bucket = ctx.unique_name("sim2real-xsvc-cbidem-").lower()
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


def _make_role(ctx, iam, bucket: str, extra: tuple = ()) -> str:
    role = ctx.unique_name("sim2real-xsvc-cbidem-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "1"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetObject", "s3:GetBucketAcl", "s3:GetBucketLocation",
                   "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}, *extra]}
    iam.put_role_policy(RoleName=role, PolicyName="build-access",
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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartBuild honours a 64-character idempotencyToken, answering its repeat with the same build,
    and refuses a 65-character one with InvalidInputException, starting no build and writing no
    artifact to S3.
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_role(ctx, iam, bucket)
    project = _make_project(ctx, cb, {
        "name": ctx.unique_name("sim2real-xsvc-cbidem-"),
        "source": {"type": "NO_SOURCE", "buildspec": (
            "version: 0.2\n"
            "phases:\n"
            "  build:\n"
            "    commands:\n"
            "      - mkdir -p dist\n"
            "      - printf '%s' \"$MARK\" > dist/mark.txt\n"
            "artifacts:\n"
            "  files:\n"
            "    - mark.txt\n"
            "  base-directory: dist\n")},
        "artifacts": {"type": "S3", "location": bucket, "path": "out", "name": "pkg",
                      "packaging": "NONE", "namespaceType": "BUILD_ID"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "timeoutInMinutes": 10,
        "tags": [_LABEL],
    })

    mark = ctx.unique_name("mark-")
    token64 = ctx.unique_name("tok").ljust(64, "0")
    token65 = ctx.unique_name("tok").ljust(65, "0")
    assert (len(token64), len(token65)) == (64, 65), f"token lengths {len(token64)}, {len(token65)}"
    env = [{"name": "MARK", "value": mark, "type": "PLAINTEXT"}]

    accepted: dict = {}
    ctx.on_cleanup(lambda: _stop_and_drain(cb, accepted))
    first = cb.start_build(projectName=project, idempotencyToken=token64,
                           environmentVariablesOverride=env)["build"]
    accepted["id"] = first["id"]
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", first["id"]), (
        f"build id {first['id']!r} is not '<project>:<uuid>'")
    repeat = cb.start_build(projectName=project, idempotencyToken=token64,
                            environmentVariablesOverride=env)["build"]
    assert repeat["id"] == first["id"], (
        "repeating StartBuild with the same 64-character token started a different build")

    stray: dict = {}
    ctx.on_cleanup(lambda: _stop_and_drain(cb, stray))

    def _too_long():
        build = cb.start_build(projectName=project, idempotencyToken=token65,
                               environmentVariablesOverride=env)["build"]
        stray["id"] = build["id"]
        return build["id"]

    got = _refusal(_too_long)
    assert got == ("InvalidInputException", "Max idempotency token length is 64"), f"a 65-character token was refused with {got!r}"

    final = _settle(ctx, cb, first["id"])
    assert final["buildStatus"] == "SUCCEEDED", f"accepted build ended {final['buildStatus']!r}"
    listed = [b for page in cb.get_paginator("list_builds_for_project").paginate(
        projectName=project) for b in page["ids"]]
    assert listed == [first["id"]], (
        f"the project lists {len(listed)} build(s); expected only the accepted one")
    uuid = first["id"].split(":", 1)[1]
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    assert keys == [f"out/{uuid}/pkg/mark.txt"], (
        f"bucket holds {keys!r}, expected only the accepted build's artifact")
    body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read().decode()
    assert body == mark, f"artifact holds {body!r}, the build was handed {mark!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
