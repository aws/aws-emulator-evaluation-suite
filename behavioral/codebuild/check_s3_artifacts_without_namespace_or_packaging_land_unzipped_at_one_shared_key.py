"""s3-artifacts-without-namespace-or-packaging-land-unzipped-at-one-shared-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-artifacts-without-namespace-or-packaging-land-unzipped-at-one-shared-key"
GROUP = "artifacts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_PATH = "drops"
_NAME = "bundle"
_SPEC = json.dumps({
    "version": 0.2,
    "phases": {"build": {"commands": [
        "mkdir -p dist",
        'printf "build %s\\n" "$CODEBUILD_BUILD_NUMBER" > dist/manifest.txt',
        "test -s dist/manifest.txt",
    ]}},
    "artifacts": {"files": ["manifest.txt"], "base-directory": "dist"},
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(s3, bucket: str) -> list[str]:
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for o in page.get("Contents", []))


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket."""
    for key in _keys(s3, bucket):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cbart-")
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _service_role(ctx, iam, bucket: str) -> str:
    """A role CodeBuild assumes, allowed only to write build output into ``bucket``."""
    role = ctx.unique_name("sim2real-cbart-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="write-output",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="write-output"),
        "NoSuchEntity"))
    return arn


def _make_project(cb, name: str, role_arn: str, bucket: str) -> None:
    """CreateProject naming only the S3 bucket, path and name, retried while the role propagates."""
    for attempt in range(9):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": _SPEC},
                artifacts={"type": "S3", "location": bucket, "path": _PATH, "name": _NAME,
                           "encryptionDisabled": True},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 20.0))
    raise AssertionError("CodeBuild never accepted the new service role")


def _finish(ctx, cb, build_id: str, _budget_s: float = 600.0) -> dict:
    """Read the build until its status is terminal, within the budget the check has left."""
    deadline = time.monotonic() + min(_budget_s, max((ctx.time_left() or 900.0) - 90, 0))
    pause = 1.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] != "IN_PROGRESS":
            return build
        assert time.monotonic() < deadline, (
            f"build still IN_PROGRESS at phase {build.get('currentPhase')!r} when the budget ran out")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _halt(cb, build_id: str, _budget_s: float = 150.0) -> None:
    """Stop the build if it still runs and wait until it is terminal, so the role outlives it."""
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    deadline = time.monotonic() + _budget_s
    pause = 1.0
    while cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        if time.monotonic() > deadline:
            raise AssertionError(f"build stayed IN_PROGRESS {_budget_s}s after StopBuild")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _build_once(ctx, cb, project: str) -> dict:
    build = cb.start_build(projectName=project)["build"]
    ctx.on_cleanup(lambda bid=build["id"]: _halt(cb, bid))
    done = _finish(ctx, cb, build["id"])
    assert done["buildStatus"] == "SUCCEEDED", (
        f"build {done.get('buildNumber')!r} ended {done['buildStatus']!r}")
    return done


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """S3 artifacts given no namespaceType or packaging default to NONE: output lands unzipped
    under path/name with no build-id segment, so every build rewrites the same object key.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ProjectArtifacts.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/create-project.html
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _make_bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    project = ctx.unique_name("sim2real-cbart-prj-")
    _make_project(cb, project, role_arn, bucket)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project),
                             "ResourceNotFoundException"))

    stored = cb.batch_get_projects(names=[project])["projects"][0]["artifacts"]
    assert (stored.get("namespaceType"), stored.get("packaging")) == ("NONE", "NONE"), (
        f"artifacts read back with namespaceType={stored.get('namespaceType')!r} "
        f"packaging={stored.get('packaging')!r}; expected the NONE defaults")
    assert (stored["type"], stored.get("location"), stored.get("path"), stored.get("name")) == (
        "S3", bucket, _PATH, _NAME), f"declared artifact settings came back as {stored!r}"

    key = f"{_PATH}/{_NAME}/manifest.txt"
    first = _build_once(ctx, cb, project)
    assert first["artifacts"].get("location") == f"arn:aws:s3:::{bucket}/{_PATH}/{_NAME}", (
        f"first build reported its artifacts at {first['artifacts'].get('location')!r}")
    assert _keys(s3, bucket) == [key], (
        f"after the first build the bucket holds {_keys(s3, bucket)!r}; expected only {key!r}")
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
    assert body == f"build {first['buildNumber']}\n", (
        f"first build's manifest reads {body!r}; build number was {first['buildNumber']!r}")

    second = _build_once(ctx, cb, project)
    assert second["buildNumber"] == first["buildNumber"] + 1, (
        f"build numbers went {first['buildNumber']!r} -> {second['buildNumber']!r}")
    assert second["artifacts"].get("location") == first["artifacts"].get("location"), (
        f"second build moved its artifacts to {second['artifacts'].get('location')!r}")
    assert _keys(s3, bucket) == [key], (
        f"after the second build the bucket holds {_keys(s3, bucket)!r}; expected only {key!r}")
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
    assert body == f"build {second['buildNumber']}\n", (
        f"the shared key reads {body!r} after build {second['buildNumber']!r} rewrote it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
