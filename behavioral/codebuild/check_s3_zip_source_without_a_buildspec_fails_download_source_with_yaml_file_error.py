"""s3-zip-source-without-a-buildspec-fails-download-source-with-yaml-file-error."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-zip-source-without-a-buildspec-fails-download-source-with-yaml-file-error"
GROUP = "buildspec-semantics"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = "codebuild-missing-buildspec"
_KEY = "source/bundle.zip"
_SOURCE_FILE = "payload/readme.txt"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bundle(body: str) -> bytes:
    """A zip holding one text file and no buildspec.yml anywhere."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(_SOURCE_FILE, body)
    return out.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, iam, bucket: str) -> str:
    """A role CodeBuild may assume that reads only the check's own source object."""
    name = ctx.unique_name("sim2real-cbnb-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]

    def drop() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="read-own-source")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read-own-source", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"}]}))
    return arn


def _make_project(ctx, cb, name: str, role_arn: str, bucket: str) -> None:
    """CreateProject on the zip with no project buildspec, retried while the role's trust propagates."""
    args = dict(
        name=name,
        source={"type": "S3", "location": f"{bucket}/{_KEY}"},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        timeoutInMinutes=10,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        tags=[{"key": "sim2real", "value": _LABEL}],
    )
    for attempt in range(10):
        try:
            cb.create_project(**args)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "not authorized" not in err.get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))


def _stop(cb, build_id: str) -> None:
    found = cb.batch_get_builds(ids=[build_id])["builds"]
    if found and not found[0]["buildComplete"]:
        cb.stop_build(id=build_id)


def _until_complete(ctx, cb, ids: list[str]) -> dict:
    """Every build by id once all report buildComplete, bounded by the check's own budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (max(30.0, left - 60.0) if left is not None else 600.0)
    while True:
        builds = {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}
        assert set(builds) == set(ids), f"BatchGetBuilds returned {len(builds)} of {len(ids)} builds"
        if all(b["buildComplete"] for b in builds.values()):
            return builds
        if time.monotonic() > deadline:
            raise AssertionError(
                f"builds still running: {[(b['buildStatus'], b['currentPhase']) for b in builds.values()]!r}"
            )
        time.sleep(2)


def _phases(build: dict) -> list[tuple]:
    return [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]


def _contexts(build: dict, phase_type: str) -> list[tuple]:
    phase = next(p for p in build["phases"] if p.get("phaseType") == phase_type)
    return [(c.get("statusCode"), c.get("message")) for c in phase.get("contexts", [])]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A build of an S3 zip that holds no buildspec.yml, on a project with none, fails in DOWNLOAD_SOURCE
    with YAML_FILE_ERROR and runs no command phase; the same zip with an inline buildspec builds.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-cbnb-src-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})
    token = ctx.unique_name("t")
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_bundle(token))

    role_arn = _service_role(ctx, iam, bucket)
    project = ctx.unique_name("sim2real-cbnb-proj-")
    _make_project(ctx, cb, project, role_arn, bucket)

    # The control reads the file only the zip could have delivered.
    control_spec = (
        "version: 0.2\nphases:\n  build:\n    commands:\n"
        f"      - test \"$(cat {_SOURCE_FILE})\" = \"$EXPECTED\"\n"
    )
    missing_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(_teardown(lambda: _stop(cb, missing_id), "ResourceNotFoundException"))
    assert re.fullmatch(re.escape(project) + ":" + _UUID, missing_id), (
        f"build id {missing_id!r} is not <project>:<uuid> for project {project!r}"
    )
    control_id = cb.start_build(
        projectName=project, buildspecOverride=control_spec,
        environmentVariablesOverride=[{"name": "EXPECTED", "value": token, "type": "PLAINTEXT"}],
    )["build"]["id"]
    ctx.on_cleanup(_teardown(lambda: _stop(cb, control_id), "ResourceNotFoundException"))
    assert re.fullmatch(re.escape(project) + ":" + _UUID, control_id), (
        f"build id {control_id!r} is not <project>:<uuid> for project {project!r}"
    )

    builds = _until_complete(ctx, cb, [missing_id, control_id])
    missing, control = builds[missing_id], builds[control_id]

    assert control["buildStatus"] == "SUCCEEDED", (
        f"the same zip with an inline buildspec ended {control['buildStatus']!r}: {_phases(control)!r}"
    )

    ok = "SUCCEEDED"
    control_ran = {t: st for t, st in _phases(control)}
    assert control_ran.get("DOWNLOAD_SOURCE") == ok and control_ran.get("BUILD") == ok, (
        f"the control must download the zip and build it: {_phases(control)!r}"
    )

    assert missing["buildStatus"] == "FAILED", (
        f"a build with no buildspec ended {missing['buildStatus']!r}: {_phases(missing)!r}"
    )
    assert missing["currentPhase"] == "COMPLETED", f"the failed build sits in {missing['currentPhase']!r}"
    assert _phases(missing) == [
        ("SUBMITTED", ok), ("QUEUED", ok), ("PROVISIONING", ok), ("DOWNLOAD_SOURCE", "FAILED"),
        ("FINALIZING", ok), ("COMPLETED", None),
    ], f"a build with no buildspec ran the phases {_phases(missing)!r}"
    got = _contexts(missing, "DOWNLOAD_SOURCE")
    assert got == [("YAML_FILE_ERROR", "YAML file does not exist")], (
        f"the failed DOWNLOAD_SOURCE phase reports contexts {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
