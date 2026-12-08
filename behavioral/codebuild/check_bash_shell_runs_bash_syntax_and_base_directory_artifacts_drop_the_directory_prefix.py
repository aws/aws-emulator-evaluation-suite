"""bash-shell-runs-bash-syntax-and-base-directory-artifacts-drop-the-directory-prefix."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bash-shell-runs-bash-syntax-and-base-directory-artifacts-drop-the-directory-prefix"
GROUP = "environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_TAG = "bash-shell-base-dir"
_ARTIFACT = "bundle"

# The probes record which shell ran them: BASH_VERSION is set only under bash, and [[ ]] is a
# bash keyword that a POSIX sh does not know, so the if takes its else branch there.
_PROBES = """      - export SHELL_SEEN="v${BASH_VERSION}"
      - if [[ a == a ]]; then export BRACKETS=matched; else export BRACKETS=unknown; fi
"""

_BASH_SPEC = """version: 0.2
env:
  shell: bash
  exported-variables:
    - SHELL_SEEN
    - BRACKETS
phases:
  build:
    commands:
""" + _PROBES + """      - mkdir -p sub/nested
      - printf 'first' > sub/one.txt
      - printf 'second' > sub/nested/two.txt
      - printf 'outside' > top.txt
artifacts:
  files:
    - '**/*'
  base-directory: sub
"""

_DEFAULT_SPEC = """version: 0.2
env:
  exported-variables:
    - SHELL_SEEN
    - BRACKETS
phases:
  build:
    commands:
""" + _PROBES


def _teardown(undo, *gone: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx, bucket: str) -> str:
    """A role only CodeBuild may assume, allowed to write artifacts into the one bucket."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cb-bashdir-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="write-artifacts",
                        PolicyDocument=json.dumps(policy))
    return arn


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _artifact_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cb-bashdir-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    return bucket


def _create_project(cb, args: dict) -> None:
    """CreateProject, waiting out a new role that CodeBuild cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            cb.create_project(**args)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)


def _bounded(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(0.0, min(want_s, left - 30.0))


def _finish(ctx, cb, build_id: str, want_s: float) -> dict:
    """BatchGetBuilds until the build is complete; raises once the wait runs out."""
    deadline = time.monotonic() + _bounded(ctx, want_s)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() >= deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after the wait; "
                                 f"phases={[p['phaseType'] for p in build.get('phases', [])]!r}")
        time.sleep(2)


def _stop_and_settle(ctx, cb, build_id: str) -> None:
    """Stop a build still running and wait for it to end, so its role and bucket outlive it."""
    if not cb.batch_get_builds(ids=[build_id])["builds"][0]["buildComplete"]:
        cb.stop_build(id=build_id)
    _finish(ctx, cb, build_id, 120)


def _phase_report(build: dict) -> list:
    return [(p["phaseType"], p.get("phaseStatus"), [c.get("message") for c in p.get("contexts", [])])
            for p in build.get("phases", [])]


def _run_build(ctx, cb, **start) -> dict:
    build_id = cb.start_build(**start)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, cb, build_id))
    build = _finish(ctx, cb, build_id, 600)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build ended {build['buildStatus']!r}, expected SUCCEEDED; phases={_phase_report(build)!r}")
    return build


def _exported(build: dict) -> dict:
    found = {v["name"]: v["value"] for v in build.get("exportedEnvironmentVariables", [])}
    assert set(found) == {"SHELL_SEEN", "BRACKETS"}, (
        f"exportedEnvironmentVariables names are {sorted(found)!r}, expected SHELL_SEEN, BRACKETS")
    return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """env shell bash runs phase commands under bash where the default shell does not, and
    base-directory sub with files '**/*' uploads sub's files with the sub/ prefix dropped.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    bucket = _artifact_bucket(ctx, s3)
    role_arn = _service_role(ctx, bucket)
    name = ctx.unique_name("sim2real-cb-bashdir-")
    _create_project(cb, {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _BASH_SPEC},
        "artifacts": {"type": "S3", "location": bucket, "path": "out", "name": _ARTIFACT,
                      "namespaceType": "NONE", "packaging": "NONE"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 10,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    })
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    under_bash = _exported(_run_build(ctx, cb, projectName=name))
    assert under_bash["SHELL_SEEN"].startswith("v") and len(under_bash["SHELL_SEEN"]) > 1, (
        f"with shell bash, BASH_VERSION read {under_bash['SHELL_SEEN'][1:]!r}, expected a version")
    assert under_bash["BRACKETS"] == "matched", (
        f"with shell bash, [[ a == a ]] gave {under_bash['BRACKETS']!r}, expected 'matched'")

    default = _exported(_run_build(ctx, cb, projectName=name, buildspecOverride=_DEFAULT_SPEC,
                                   artifactsOverride={"type": "NO_ARTIFACTS"}))
    assert default["SHELL_SEEN"] == "v", (
        f"with no shell set, BASH_VERSION read {default['SHELL_SEEN'][1:]!r}, expected it unset "
        f"under the default /bin/sh")
    assert default["BRACKETS"] == "unknown", (
        f"with no shell set, [[ a == a ]] gave {default['BRACKETS']!r}, expected 'unknown' "
        f"under the default /bin/sh")

    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    keys = sorted(o["Key"] for page in pages for o in page.get("Contents", []))
    want = [f"out/{_ARTIFACT}/nested/two.txt", f"out/{_ARTIFACT}/one.txt"]
    assert keys == want, f"the bucket holds {keys!r}, expected exactly {want!r}"
    for key, body in ((want[1], b"first"), (want[0], b"second")):
        got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert got == body, f"{key!r} holds {got!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
