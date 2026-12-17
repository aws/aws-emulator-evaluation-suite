"""codebuild-minimal-project-stores-its-s3-artifact-under-the-project-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-minimal-project-stores-its-s3-artifact-under-the-project-name"
GROUP = "artifacts"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = "codebuild-minimal-project"


def _undo(fn, *missing):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role, policy):
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _object_keys(s3, bucket):
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        found.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(found)


def _wait_build(cb, build_id, budget_s):
    """The build once buildComplete is true; raises if it is still running at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['currentPhase']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.4, 8.0)


def _stop_and_settle(cb, build_id):
    """Stop a build that may still run, then wait until it is terminal so its role outlives it."""
    try:
        cb.stop_build(id=build_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidInputException", "ResourceNotFoundException"):
            raise
    _wait_build(cb, build_id, 240)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A project created without description, tags, timeout or key gets the documented defaults,
    and an S3 artifact with no name, path, namespace or packaging lands under the project's name.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbmin-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the default bucket Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    project = ctx.unique_name("sim2real-xsvc-cbmin-proj-")
    role = ctx.unique_name("sim2real-xsvc-cbmin-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _drop_role(iam, role, "artifact-write"), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="artifact-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/{project}/*"}]}))

    spec = {"version": 0.2,
            "phases": {"build": {"commands": [
                "mkdir -p dist",
                'printf "%s" "$CODEBUILD_BUILD_ID" > dist/build-id.txt']}},
            "artifacts": {"files": ["dist/build-id.txt"]}}
    request = {
        "name": project,
        "source": {"type": "NO_SOURCE", "buildspec": json.dumps(spec)},
        "artifacts": {"type": "S3", "location": bucket},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        # Logs are on by default and would need a logs grant; they are not under test here.
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
    }
    pause = 2.0
    for attempt in range(10):
        try:
            created = cb.create_project(**request)["project"]
            break
        except ClientError as exc:
            # The new role's trust policy takes a moment to reach CodeBuild.
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"] \
                    or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_undo(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    stored = cb.batch_get_projects(names=[project])["projects"]
    assert len(stored) == 1, f"BatchGetProjects returned {len(stored)} projects for one name"
    stored = stored[0]
    assert stored["artifacts"] == created["artifacts"], (
        f"read-back artifacts {stored['artifacts']!r} differ from create {created['artifacts']!r}")
    art = stored["artifacts"]
    assert (art["type"], art["location"], art.get("name"), art.get("namespaceType"),
            art.get("packaging")) == ("S3", bucket, project, "NONE", "NONE"), (
        f"artifact defaults were {art!r}; expected name=project, namespaceType and packaging NONE")
    assert stored["timeoutInMinutes"] == 60, f"default timeout {stored['timeoutInMinutes']!r}"
    assert stored["queuedTimeoutInMinutes"] == 480, (
        f"default queued timeout {stored['queuedTimeoutInMinutes']!r}")
    assert stored["encryptionKey"] == f"arn:aws:kms:{ctx.region}:{ctx.account}:alias/aws/s3", (
        f"default encryption key was {stored.get('encryptionKey')!r}")
    assert "description" not in stored, f"an unset description read back {stored['description']!r}"
    assert not stored.get("tags"), f"an untagged project read back tags {stored['tags']!r}"

    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_and_settle(cb, build_id))
    left = ctx.time_left()
    final = _wait_build(cb, build_id, 600 if left is None else max(30.0, min(600.0, left - 120)))
    assert final["buildStatus"] == "SUCCEEDED", (
        f"build ended {final['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus'), p.get('contexts')) for p in final['phases']]!r}")
    assert final["artifacts"]["location"] == f"arn:aws:s3:::{bucket}/{project}", (
        f"build reported artifact location {final['artifacts'].get('location')!r}")

    key = f"{project}/dist/build-id.txt"
    keys = _object_keys(s3, bucket)
    assert keys == [key], f"bucket holds {keys!r}; expected only {key!r}"
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
    assert body == build_id, f"artifact holds {body!r}, not the id of the build that wrote it"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
