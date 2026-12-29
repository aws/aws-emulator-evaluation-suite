"""codebuild-buildspec-artifact-name-is-ignored-unless-the-build-sets-override-artifact-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-buildspec-artifact-name-is-ignored-unless-the-build-sets-override-artifact-name"
GROUP = "cross-service"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_TAG = "codebuild-artifact-name-override"
_PROJECT_NAME = "configured-name"
# The buildspec name is evaluated by the build's shell, so each build gets its own folder.
_BUILDSPEC = """version: 0.2
phases:
  build:
    commands:
      - printf '%s' "$CODEBUILD_BUILD_ID" > written-by.txt
artifacts:
  files:
    - written-by.txt
  name: renamed/$CODEBUILD_BUILD_NUMBER/output
"""
_DONE = ("SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED")


def _swallow(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the codes meaning it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found.extend(obj["Key"] for obj in page.get("Contents", []))
    return sorted(found)


def _halt_if_running(cb, build_id: str) -> None:
    """Stop a build still running at teardown and wait until it has ended."""
    builds = cb.batch_get_builds(ids=[build_id])["builds"]
    if not builds or builds[0]["buildComplete"]:
        return
    try:
        cb.stop_build(id=build_id)
    except ClientError as exc:
        # A build that ends between the read and the stop is refused as already complete.
        if exc.response["Error"]["Code"] != "InvalidInputException":
            raise
    deadline = time.monotonic() + 20
    while True:
        builds = cb.batch_get_builds(ids=[build_id])["builds"]
        if not builds or builds[0]["buildComplete"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"build {build_id} had not ended 20s after StopBuild")
        time.sleep(2)


def _project_with_role_retry(cb, spec: dict) -> None:
    """CreateProject, retried while the new service role is not yet assumable by CodeBuild."""
    pause = 2.0
    for attempt in range(10):
        try:
            cb.create_project(**spec)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)


def _await_end(cb, ids: list[str], budget_s: float) -> dict[str, dict]:
    deadline = time.monotonic() + budget_s
    while True:
        builds = {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}
        if len(builds) == len(ids) and all(b["buildStatus"] in _DONE for b in builds.values()):
            return builds
        if time.monotonic() > deadline:
            states = {i: builds.get(i, {}).get("currentPhase") for i in ids}
            raise AssertionError(f"builds not finished after {budget_s:.0f}s: {states!r}")
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A buildspec artifacts name is not used for the S3 upload unless overrideArtifactName is
    set: without it the build writes under the project's name and nothing under the buildspec's;
    with it on StartBuild the shell-evaluated buildspec name places the upload instead.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ProjectArtifacts.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-cbname-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_swallow(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})

    role = ctx.unique_name("sim2real-cbname-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # The partition is the one the captured ARN names; the rest is this account and role.
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}")
    iam.put_role_policy(RoleName=role, PolicyName="upload", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
    ctx.on_cleanup(_swallow(lambda: iam.delete_role_policy(RoleName=role, PolicyName="upload"),
                            "NoSuchEntity"))

    project = ctx.unique_name("sim2real-cbname-")
    artifacts = {"type": "S3", "location": bucket, "name": _PROJECT_NAME,
                 "packaging": "NONE", "namespaceType": "NONE"}
    _project_with_role_retry(cb, {
        "name": project,
        "source": {"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        "artifacts": artifacts,
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    })
    ctx.on_cleanup(_swallow(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    stored = cb.batch_get_projects(names=[project])["projects"][0]["artifacts"]
    assert not stored.get("overrideArtifactName"), (
        f"project created without the flag stored overrideArtifactName="
        f"{stored.get('overrideArtifactName')!r}")

    plain = cb.start_build(projectName=project)["build"]
    ctx.on_cleanup(lambda bid=plain["id"]: _halt_if_running(cb, bid))
    renamed = cb.start_build(projectName=project,
                             artifactsOverride={**artifacts, "overrideArtifactName": True})["build"]
    ctx.on_cleanup(lambda bid=renamed["id"]: _halt_if_running(cb, bid))
    for label, build in (("first", plain), ("second", renamed)):
        assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", build["id"]), (
            f"the {label} StartBuild returned id {build['id']!r}")
        number = build.get("buildNumber")
        assert isinstance(number, int) and number >= 1, (
            f"the {label} StartBuild returned buildNumber {number!r}")
    assert plain["buildNumber"] != renamed["buildNumber"], (
        f"both builds share buildNumber {plain['buildNumber']!r}")

    left = ctx.time_left()
    left = 600.0 if left is None else left
    done = _await_end(cb, [plain["id"], renamed["id"]], max(30.0, left - 90.0))
    outcomes = {bid: (b["buildStatus"], b["currentPhase"]) for bid, b in done.items()}
    assert all(o == ("SUCCEEDED", "COMPLETED") for o in outcomes.values()), (
        f"both builds must succeed; got {sorted(outcomes.values())!r}")

    plain_key = f"{_PROJECT_NAME}/written-by.txt"
    renamed_prefix = f"renamed/{renamed['buildNumber']}/output/"
    renamed_key = f"{renamed_prefix}written-by.txt"

    plain_loc = done[plain["id"]]["artifacts"]["location"]
    assert plain_loc == f"arn:aws:s3:::{bucket}/{_PROJECT_NAME}", (
        f"the build without the flag reported artifact location {plain_loc!r}")
    renamed_loc = done[renamed["id"]]["artifacts"]["location"]
    assert renamed_loc == f"arn:aws:s3:::{bucket}/renamed/{renamed['buildNumber']}/output", (
        f"the build with the flag reported artifact location {renamed_loc!r}")

    # Both builds have finished uploading, so what the bucket holds now is all either wrote.
    under_renamed = _keys_under(s3, bucket, "renamed/")
    assert under_renamed == [renamed_key], (
        f"keys under renamed/ are {under_renamed!r}; expected only {renamed_key!r} from the "
        f"build that set the flag (build number {renamed['buildNumber']}), none from build "
        f"number {plain['buildNumber']}")
    under_project = _keys_under(s3, bucket, f"{_PROJECT_NAME}/")
    assert under_project == [plain_key], (
        f"keys under {_PROJECT_NAME}/ are {under_project!r}; expected only {plain_key!r}")

    plain_body = s3.get_object(Bucket=bucket, Key=plain_key)["Body"].read().decode()
    assert plain_body == plain["id"], (
        f"{plain_key} holds {plain_body!r}, expected the id of the build without the flag")
    renamed_body = s3.get_object(Bucket=bucket, Key=renamed_key)["Body"].read().decode()
    assert renamed_body == renamed["id"], (
        f"{renamed_key} holds {renamed_body!r}, expected the id of the build with the flag")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
