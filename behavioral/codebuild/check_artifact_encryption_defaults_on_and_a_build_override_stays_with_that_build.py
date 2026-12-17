"""artifact-encryption-defaults-on-and-a-build-override-stays-with-that-build."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "artifact-encryption-defaults-on-and-a-build-override-stays-with-that-build"
GROUP = "artifacts"
SERVICES = ["codebuild"]

_TAG = "artifact-encryption"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_BUILDSPEC = json.dumps({
    "version": "0.2",
    "phases": {"build": {"commands": ["printf 'artifact body' > result.txt"]}},
    "artifacts": {"files": ["result.txt"]},
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cbenc-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    return bucket


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx, bucket) -> str:
    """A CodeBuild role allowed to upload into ``bucket`` and nothing else."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cbenc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="artifact-writer", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }))
    return arn


def _create_once_role_trusted(cb, args):
    """CreateProject, waiting out a new role's trust propagation with a bounded retry."""
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; this retry is the wait.
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _until(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _stop_and_settle(cb, build_id):
    """Stop the build if it still runs, then wait until it is complete."""
    if not cb.batch_get_builds(ids=[build_id])["builds"][0]["buildComplete"]:
        cb.stop_build(id=build_id)
    _until(lambda: cb.batch_get_builds(ids=[build_id])["builds"][0],
           lambda b: b["buildComplete"], 120, "stopped build completion")


def _build_id_shape(project, build_id, which):
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", build_id), (
        f"StartBuild returned {which} an id that is not '<project>:<uuid>'"
    )


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A project whose S3 artifacts omit encryptionDisabled reads back false, and its build
    inherits it and uploads under KMS; a build overriding it to true uploads without KMS, under
    the bucket's default S3-managed encryption, while the project keeps false.
    """
    cb = ctx.client("codebuild")
    bucket = _bucket(ctx)
    role_arn = _service_role(ctx, bucket)
    project = ctx.unique_name("sim2real-cbenc-proj-")
    made = _create_once_role_trusted(cb, {
        "name": project,
        "source": {"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        "artifacts": {"type": "S3", "location": bucket, "name": "inherited",
                      "packaging": "NONE"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 10,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    })
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))
    assert made["artifacts"].get("encryptionDisabled") is False, (
        f"CreateProject returned artifacts {made['artifacts']!r}; expected encryptionDisabled false"
    )

    default_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_and_settle(cb, default_id))
    _build_id_shape(project, default_id, "the default build")
    override_id = cb.start_build(projectName=project, artifactsOverride={
        "type": "S3", "location": bucket, "name": "overridden", "packaging": "NONE",
        "encryptionDisabled": True,
    })["build"]["id"]
    ctx.on_cleanup(lambda: _stop_and_settle(cb, override_id))
    _build_id_shape(project, override_id, "the overriding build")

    builds = _until(lambda: cb.batch_get_builds(ids=[default_id, override_id])["builds"],
                    lambda bs: len(bs) == 2 and all(b["buildComplete"] for b in bs),
                    _cap(ctx, 600), "both builds complete")
    by_id = {b["id"]: b for b in builds}
    for bid in (default_id, override_id):
        assert by_id[bid]["buildStatus"] == "SUCCEEDED", (
            f"a build ended {by_id[bid]['buildStatus']!r}; phases "
            f"{[(p['phaseType'], p.get('phaseStatus')) for p in by_id[bid].get('phases', [])]!r}"
        )
    inherited = by_id[default_id]["artifacts"]
    overridden = by_id[override_id]["artifacts"]
    assert inherited.get("encryptionDisabled") is False, (
        f"the default build's artifacts were {inherited!r}; expected encryptionDisabled false"
    )
    assert overridden.get("encryptionDisabled") is True, (
        f"the overriding build's artifacts were {overridden!r}; expected encryptionDisabled true"
    )
    assert inherited.get("location") == f"arn:aws:s3:::{bucket}/inherited", (
        f"the default build's artifact location {inherited.get('location')!r} is not its upload"
    )
    assert overridden.get("location") == f"arn:aws:s3:::{bucket}/overridden", (
        f"the overriding build's artifact location {overridden.get('location')!r} is not its upload"
    )

    s3 = ctx.client("s3")
    keys = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", []))
    assert keys == ["inherited/result.txt", "overridden/result.txt"], (
        f"the artifact bucket holds {keys!r}; expected one result.txt under each build's name"
    )
    for key in keys:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body == b"artifact body", f"{key} holds {body!r}, not what the build wrote"
    sse = {k: s3.head_object(Bucket=bucket, Key=k).get("ServerSideEncryption") for k in keys}
    assert sse == {"inherited/result.txt": "aws:kms", "overridden/result.txt": "AES256"}, (
        f"uploaded objects carry ServerSideEncryption {sse!r}; expected the inheriting build's "
        "under KMS and the overriding build's under the bucket's default S3-managed encryption"
    )

    kept = cb.batch_get_projects(names=[project])["projects"][0]["artifacts"]
    assert (kept.get("encryptionDisabled"), kept.get("name")) == (False, "inherited"), (
        f"after the override build the project's artifacts read {kept!r}; expected them unchanged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
