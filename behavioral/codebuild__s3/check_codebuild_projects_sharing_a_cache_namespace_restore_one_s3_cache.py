"""codebuild-projects-sharing-a-cache-namespace-restore-one-s3-cache."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-projects-sharing-a-cache-namespace-restore-one-s3-cache"
GROUP = "cache"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = {"key": "sim2real", "value": "cbns"}
_BUILD_BUDGET_S = 600
_SETUP_BUDGET_S = 120
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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
    bucket = ctx.unique_name("sim2real-xsvc-cbns-").lower()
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
    role = ctx.unique_name("sim2real-xsvc-cbns-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "1"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        "CreateRole answered an ARN that is not arn:aws:iam::<account>:role/<name>")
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


def _cache_spec(key: str) -> str:
    """A buildspec that reports what it found in the keyed cache and seeds it when empty."""
    return (
        "version: 0.2\n"
        "env:\n"
        "  exported-variables:\n"
        "    - FOUND\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        "      - mkdir -p warm\n"
        "      - |\n"
        "        if test -f warm/seed; then\n"
        "          export FOUND=\"$(cat warm/seed)\"\n"
        "        else\n"
        "          export FOUND=empty\n"
        "          printf '%s' \"$SEED\" > warm/seed\n"
        "        fi\n"
        "cache:\n"
        f"  key: {key}\n"
        "  paths:\n"
        "    - 'warm/**/*'\n"
    )


def _found(ctx, cb, project: str, seed: str, holder: dict) -> str:
    """Run one build of ``project`` handed ``seed``; return what it found in the cache."""
    ctx.on_cleanup(lambda: _stop_and_drain(cb, holder))
    build = cb.start_build(projectName=project, environmentVariablesOverride=[
        {"name": "SEED", "value": seed, "type": "PLAINTEXT"}])["build"]
    holder["id"] = build["id"]
    assert re.fullmatch(rf"{re.escape(project)}:{_UUID}", build["id"]), (
        f"build id {build['id']!r} is not '<project>:<uuid>'")
    final = _settle(ctx, cb, build["id"])
    phases = [(p["phaseType"], p.get("phaseStatus")) for p in final.get("phases", [])]
    assert final["buildStatus"] == "SUCCEEDED", (
        f"a build of a cache project ended {final['buildStatus']!r}; phases {phases!r}")
    exported = {v["name"]: v["value"] for v in final.get("exportedEnvironmentVariables", [])}
    assert "FOUND" in exported, f"the build exported {exported!r}, not FOUND"
    return exported["FOUND"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Two projects sharing a cacheNamespace, cache key, paths and S3 location share one cache:
    the second restores what the first saved, while a twin in another namespace finds it empty.
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_role(ctx, iam, bucket)
    key = ctx.unique_name("deps-")
    shared_ns = ctx.unique_name("ns-shared-")
    other_ns = ctx.unique_name("ns-other-")

    def _project(namespace: str) -> str:
        return _make_project(ctx, cb, {
            "name": ctx.unique_name("sim2real-xsvc-cbns-"),
            "source": {"type": "NO_SOURCE", "buildspec": _cache_spec(key)},
            "artifacts": {"type": "NO_ARTIFACTS"},
            "cache": {"type": "S3", "location": f"{bucket}/cache",
                      "cacheNamespace": namespace},
            "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                            "computeType": "BUILD_GENERAL1_SMALL"},
            "serviceRole": role_arn,
            "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
            "timeoutInMinutes": 10,
            "tags": [_LABEL],
        })

    writer = _project(shared_ns)
    reader = _project(shared_ns)
    outsider = _project(other_ns)
    stored = cb.batch_get_projects(names=[reader])["projects"][0]["cache"]
    assert stored.get("cacheNamespace") == shared_ns, (
        f"BatchGetProjects returned cache {stored!r}, without the namespace it was created with")

    seed = ctx.unique_name("seed-")
    seen = _found(ctx, cb, writer, seed, {})
    assert seen == "empty", f"the first build in a fresh namespace found {seen!r} in the cache"
    saved = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix="cache/") for o in page.get("Contents", [])]
    assert saved, "no cache object landed under the project's S3 cache location"

    shared = _found(ctx, cb, reader, ctx.unique_name("unused-"), {})
    assert shared == seed, (
        f"a project in the same namespace restored {shared!r}, expected the seed {seed!r}")
    apart = _found(ctx, cb, outsider, ctx.unique_name("unused-"), {})
    assert apart == "empty", (
        f"a project in another namespace restored {apart!r}; it must not see the shared cache")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
