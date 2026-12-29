"""buildspec-exclude-paths-covering-every-match-fails-the-upload-and-lands-nothing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "buildspec-exclude-paths-covering-every-match-fails-the-upload-and-lands-nothing"
GROUP = "artifacts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_DONE = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_WRITE = [
    "mkdir -p out/docs out/logs",
    "printf 'kept page\\n' > out/docs/page.txt",
    "printf 'trace line\\n' > out/logs/trace.log",
]


def _teardown(undo, *gone: str):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _spec(artifacts: dict) -> str:
    return json.dumps({"version": 0.2, "phases": {"build": {"commands": _WRITE}},
                       "artifacts": artifacts})


def _drop_bucket(s3, bucket: str) -> None:
    keys = [{"Key": o["Key"]}
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _finish(ctx, cb, build_id: str) -> dict:
    """Read the build until it reports a terminal status, bounded by the check's budget."""
    left = ctx.time_left()
    limit = 600.0 if left is None else max(30.0, min(600.0, left - 90))
    deadline = time.monotonic() + limit
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _DONE:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after {limit:.0f}s")
        time.sleep(2)


def _halt(ctx, cb, build_id: str) -> None:
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    _finish(ctx, cb, build_id)


def _start(ctx, cb, **kwargs) -> str:
    """StartBuild, waiting out only the window in which the new role is not yet assumable."""
    for attempt in range(10):
        try:
            build_id = cb.start_build(**kwargs)["build"]["id"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "").lower()
            if exc.response["Error"]["Code"] != "InvalidInputException" or "assume" not in message:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda b=build_id: _halt(ctx, cb, b))
        return build_id
    raise AssertionError("CodeBuild could not assume the project role after 10 attempts")


def _objects(s3, bucket: str, prefix: str) -> dict[str, str]:
    listed = s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", [])
    return {o["Key"]: s3.get_object(Bucket=bucket, Key=o["Key"])["Body"].read().decode()
            for o in listed}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A build whose exclude-paths removes every file its artifact patterns match fails
    UPLOAD_ARTIFACTS as a client error and uploads nothing; excluding only some files uploads the rest.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-cbexcl-").lower()
    placement = ({} if ctx.region == "us-east-1"
                 else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    name = ctx.unique_name("sim2real-behav-cbexcl-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:PutObject", "s3:GetBucketAcl", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="upload", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="upload"),
                             "NoSuchEntity"))

    excluding_all = _spec({"files": ["**/*"], "base-directory": "out",
                           "exclude-paths": ["**/*"]})
    s3_artifacts = {"type": "S3", "location": bucket, "name": "empty", "namespaceType": "NONE",
                    "packaging": "NONE", "encryptionDisabled": True}
    for attempt in range(10):
        try:
            cb.create_project(
                name=name, source={"type": "NO_SOURCE", "buildspec": excluding_all},
                artifacts=s3_artifacts,
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
                serviceRole=role_arn, timeoutInMinutes=10,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "").lower()
            if exc.response["Error"]["Code"] != "InvalidInputException" or "assume" not in message:
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("CreateProject kept refusing the new role after 10 attempts")
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    refused = _finish(ctx, cb, _start(ctx, cb, projectName=name))
    assert refused["buildStatus"] == "FAILED", (
        f"build excluding every match ended {refused['buildStatus']!r}")
    status = {p["phaseType"]: p.get("phaseStatus") for p in refused["phases"]}
    assert status.get("BUILD") == "SUCCEEDED", f"BUILD phase ended {status.get('BUILD')!r}"
    assert status.get("UPLOAD_ARTIFACTS") == "FAILED", (
        f"UPLOAD_ARTIFACTS phase ended {status.get('UPLOAD_ARTIFACTS')!r}")
    upload = next(p for p in refused["phases"] if p["phaseType"] == "UPLOAD_ARTIFACTS")
    contexts = [(c.get("statusCode"), c.get("message")) for c in upload.get("contexts", [])]
    assert contexts == [("CLIENT_ERROR", "no matching artifact paths found")], (
        f"UPLOAD_ARTIFACTS contexts {contexts!r}")
    landed = _objects(s3, bucket, "")
    assert landed == {}, f"the failed upload still wrote {sorted(landed)!r}"

    partial = _spec({"files": ["**/*"], "base-directory": "out", "exclude-paths": ["**/*.log"]})
    control = _finish(ctx, cb, _start(
        ctx, cb, projectName=name, buildspecOverride=partial,
        artifactsOverride={**s3_artifacts, "name": "partial"}))
    assert control["buildStatus"] == "SUCCEEDED", (
        f"control build ended {control['buildStatus']!r} in {control.get('currentPhase')!r}")
    landed = _objects(s3, bucket, "")
    assert landed == {"partial/docs/page.txt": "kept page\n"}, f"bucket holds {landed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
