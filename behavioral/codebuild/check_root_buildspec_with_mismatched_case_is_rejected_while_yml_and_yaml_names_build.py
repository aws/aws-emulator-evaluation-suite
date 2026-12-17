"""root-buildspec-with-mismatched-case-is-rejected-while-yml-and-yaml-names-build."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "root-buildspec-with-mismatched-case-is-rejected-while-yml-and-yaml-names-build"
GROUP = "build-environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_KEY = "input/source.zip"
_SPEC = """version: 0.2
env:
  exported-variables:
    - RAN_FROM
phases:
  build:
    commands:
      - 'export RAN_FROM="$(cat marker.txt)"'
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pack(members: dict[str, str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, body in members.items():
            zf.writestr(path, body)
    return out.getvalue()


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _stop_if_running(cb, build_id: str) -> None:
    """Stop a build left running and wait until CodeBuild marks it complete."""
    found = cb.batch_get_builds(ids=[build_id])["builds"]
    if not found or found[0].get("buildComplete"):
        return
    cb.stop_build(id=build_id)
    end = time.monotonic() + 60
    while time.monotonic() < end:
        found = cb.batch_get_builds(ids=[build_id])["builds"]
        if not found or found[0].get("buildComplete"):
            return
        time.sleep(2)
    raise AssertionError(f"build {build_id!r} still not complete 60 s after StopBuild")


def _create_project_retrying(cb, **spec) -> None:
    """CreateProject, retried while CodeBuild cannot yet assume the new role."""
    for attempt in range(10):
        try:
            cb.create_project(**spec)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = (err["Code"] == "InvalidInputException"
                         and "assume" in err.get("Message", "").lower())
            if not retryable or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _finish(ctx, cb, build_id: str) -> dict:
    """Poll BatchGetBuilds until the build is complete, within the time the runner allows."""
    left = ctx.time_left()
    budget = 600.0 if left is None else max(10.0, min(600.0, left - 30.0))
    end = time.monotonic() + budget
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build.get("buildComplete"):
            return build
        assert time.monotonic() < end, (
            f"build still {build.get('buildStatus')!r} in phase {build.get('currentPhase')!r} "
            f"when the wait ended"
        )
        time.sleep(2)


def _phase_status(build: dict) -> dict:
    return {p["phaseType"]: p.get("phaseStatus") for p in build.get("phases", [])}


def _phase_contexts(build: dict, phase: str) -> list:
    return [(c.get("statusCode"), c.get("message"))
            for p in build.get("phases", []) if p["phaseType"] == phase
            for c in p.get("contexts") or []]


def _exported(build: dict) -> dict:
    return {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables") or []}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A zip whose root buildspec is named BuildSpec.yml fails DOWNLOAD_SOURCE with YAML_FILE_ERROR
    and runs no command; the same content named buildspec.yml, or buildspec.yaml, then builds.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cbext-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    marker = ctx.unique_name("marker-")
    s3.put_object(Bucket=bucket, Key=_KEY,
                  Body=_pack({"BuildSpec.yml": _SPEC, "marker.txt": marker}))

    role = ctx.unique_name("sim2real-cbext-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="source-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"}]}))

    project = ctx.unique_name("sim2real-cbext-")
    _create_project_retrying(
        cb, name=project,
        source={"type": "S3", "location": f"{bucket}/{_KEY}"},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        timeoutInMinutes=10,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project),
                             "ResourceNotFoundException"))

    refused_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(cb, refused_id),
                             "ResourceNotFoundException"))
    refused = _finish(ctx, cb, refused_id)
    statuses = _phase_status(refused)
    assert refused["buildStatus"] == "FAILED", (
        f"a zip holding only BuildSpec.yml built with status {refused['buildStatus']!r}; "
        f"phases {statuses!r}"
    )
    assert statuses.get("DOWNLOAD_SOURCE") == "FAILED", (
        f"DOWNLOAD_SOURCE should fail with no buildspec under its exact name; phases {statuses!r}"
    )
    assert _phase_contexts(refused, "DOWNLOAD_SOURCE") == [
        ("YAML_FILE_ERROR", "YAML file does not exist")
    ], f"DOWNLOAD_SOURCE contexts were {_phase_contexts(refused, 'DOWNLOAD_SOURCE')!r}"
    assert "BUILD" not in statuses, (
        f"no command phase may run without a matching buildspec name; phases {statuses!r}"
    )
    assert "RAN_FROM" not in _exported(refused), (
        f"the BuildSpec.yml commands ran anyway: exported {_exported(refused)!r}"
    )

    # Repair only the file name, keeping the same buildspec and project.
    for name in ("buildspec.yml", "buildspec.yaml"):
        s3.put_object(Bucket=bucket, Key=_KEY,
                      Body=_pack({name: _SPEC, "marker.txt": marker}))
        built_id = cb.start_build(projectName=project)["build"]["id"]
        ctx.on_cleanup(_teardown(lambda bid=built_id: _stop_if_running(cb, bid),
                                 "ResourceNotFoundException"))
        built = _finish(ctx, cb, built_id)
        assert built["buildStatus"] == "SUCCEEDED", (
            f"the zip with a root {name} ended {built['buildStatus']!r}; phases "
            f"{_phase_status(built)!r}"
        )
        assert _phase_status(built).get("BUILD") == "SUCCEEDED", (
            f"the BUILD phase from {name} did not succeed: {_phase_status(built)!r}"
        )
        assert _exported(built).get("RAN_FROM") == marker, (
            f"the root {name} should export the zip's marker {marker!r}; exported "
            f"{_exported(built)!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
