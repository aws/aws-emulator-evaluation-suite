"""start-build-s3-logs-bucket-owner-access-outside-enum-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-s3-logs-bucket-owner-access-outside-enum-rejected"
GROUP = "logs"
SERVICES = ["codebuild"]

_BUILD_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LOG_PREFIX = "build-logs"
_MARKER = "s3 log owner access marker"
_DONE = ("SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED")


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and raises unless the error says the resource is gone."""

    def run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run


def _drop_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    if listed:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
    s3.delete_bucket(Bucket=bucket)


def _poll_build(ctx, cb, build_id: str) -> dict:
    """Read the build until its status is terminal, bounded by the time the check has left."""
    left = ctx.time_left()
    limit = time.monotonic() + (min(left - 45, 600) if left else 600)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _DONE:
            return build
        assert time.monotonic() < limit, f"build still {build['buildStatus']!r} at the wait bound"
        time.sleep(2)


def _halt_build(ctx, cb, build_id: str) -> None:
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    _poll_build(ctx, cb, build_id)


def _poll_log_objects(s3, bucket: str) -> list[dict]:
    """List the build-log objects until one appears; the upload follows the build's end."""
    limit = time.monotonic() + 120
    while True:
        found = s3.list_objects_v2(Bucket=bucket, Prefix=f"{_LOG_PREFIX}/").get("Contents", [])
        if found:
            return found
        assert time.monotonic() < limit, "no build log object reached the bucket"
        time.sleep(2)


def _until_role_usable(call):
    """Repeat ``call`` while CodeBuild cannot yet assume the newly created service role."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "AssumeRole" not in err.get("Message", ""):
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("CodeBuild never accepted the new service role")


def _s3_logs(bucket: str, access: str) -> dict:
    # The override replaces the whole logsConfig, so CloudWatch Logs stay off only when restated.
    return {"cloudWatchLogs": {"status": "DISABLED"},
            "s3Logs": {"status": "ENABLED", "location": f"{bucket}/{_LOG_PREFIX}",
                       "bucketOwnerAccess": access}}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBuild refuses an S3 logs bucketOwnerAccess outside NONE, READ_ONLY and FULL and starts
    no build; FULL starts one that writes its log to the bucket and leaves the project unchanged.
    """
    cb = ctx.client("codebuild")
    unvalidated = ctx.client("codebuild", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-cblogown-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-behav-cblogown-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    log_writes = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetBucketAcl", "s3:GetBucketLocation",
                   "s3:PutBucketAcl"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="s3-build-logs",
                        PolicyDocument=json.dumps(log_writes))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="s3-build-logs"), "NoSuchEntity"))

    project = ctx.unique_name("sim2real-behav-cblogown-")
    spec = json.dumps({"version": 0.2,
                       "phases": {"build": {"commands": [f"echo '{_MARKER}'"]}}})
    _until_role_usable(lambda: cb.create_project(
        name=project,
        source={"type": "NO_SOURCE", "buildspec": spec},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _BUILD_IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        timeoutInMinutes=10,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        tags=[{"key": "sim2real", "value": CHECK}],
    ))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    for access in ("WRITE", "full"):
        got = _refusal(lambda a=access: unvalidated.start_build(
            projectName=project, logsConfigOverride=_s3_logs(bucket, a)))
        assert got == (
            "InvalidInputException",
            "Invalid logsConfig: BucketOwnerAccess must be NONE, READ_ONLY, or FULL"), (
            f"S3 logs bucketOwnerAccess {access!r} answered {got!r}")
    after_refusals = cb.list_builds_for_project(projectName=project)["ids"]
    assert after_refusals == [], f"refused starts left {len(after_refusals)} build(s) on the project"

    started = _until_role_usable(lambda: cb.start_build(
        projectName=project, logsConfigOverride=_s3_logs(bucket, "FULL")))["build"]
    build_id = started["id"]
    ctx.on_cleanup(lambda: _halt_build(ctx, cb, build_id))

    finished = _poll_build(ctx, cb, build_id)
    assert finished["buildStatus"] == "SUCCEEDED", (
        f"build ended {finished['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in finished.get('phases', [])]!r}")
    s3_logs = finished.get("logs", {}).get("s3Logs", {})
    assert s3_logs.get("status") == "ENABLED", f"build S3 logs settings {s3_logs!r}"
    assert s3_logs.get("bucketOwnerAccess") == "FULL", f"build S3 logs settings {s3_logs!r}"

    objects = _poll_log_objects(s3, bucket)
    assert len(objects) == 1, f"{len(objects)} log objects under the prefix: {[o['Key'] for o in objects]!r}"
    raw = s3.get_object(Bucket=bucket, Key=objects[0]["Key"])["Body"].read()
    text = gzip.decompress(raw).decode("utf-8", "replace")
    assert _MARKER in text, f"the build log in the bucket lacks the echoed line: {text[-400:]!r}"

    stored = cb.batch_get_projects(names=[project])["projects"][0]["logsConfig"]["s3Logs"]
    assert stored.get("status") == "DISABLED", f"project S3 logs changed to {stored!r}"
    ids = cb.list_builds_for_project(projectName=project)["ids"]
    assert ids == [build_id], f"project lists {len(ids)} build(s), expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
