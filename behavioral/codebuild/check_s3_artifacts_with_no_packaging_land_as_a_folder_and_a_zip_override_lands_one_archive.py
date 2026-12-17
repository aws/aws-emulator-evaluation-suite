"""s3-artifacts-with-no-packaging-land-as-a-folder-and-a-zip-override-lands-one-archive."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-artifacts-with-no-packaging-land-as-a-folder-and-a-zip-override-lands-one-archive"
GROUP = "artifacts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_TAG = "s3-artifact-packaging-default"
_ALPHA = "alpha-line-7f3\n"
_BETA = "beta-line-c19\n"

_BUILDSPEC = """version: 0.2
phases:
  build:
    commands:
      - mkdir -p bundle/nested
      - printf 'alpha-line-7f3\\n' > bundle/alpha.txt
      - printf 'beta-line-c19\\n' > bundle/nested/beta.txt
artifacts:
  base-directory: bundle
  files:
    - '**/*'
"""


def _ignore(*codes):
    """Run ``undo`` and accept only the resource's own not-found codes."""

    def wrap(undo):
        def run_undo():
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in codes:
                    raise

        return run_undo

    return wrap


def _drop_role(iam, role):
    _ignore("NoSuchEntity")(lambda: iam.delete_role_policy(RoleName=role, PolicyName="build"))()
    _ignore("NoSuchEntity")(lambda: iam.delete_role(RoleName=role))()


def _drop_bucket(s3, bucket):
    def undo():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)

    _ignore("NoSuchBucket")(undo)()


def _make_project(cb, args):
    """CreateProject, waiting out the new role's trust propagation with a bounded backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err.get("Message", ""):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _budget_s(ctx, cap):
    """``cap`` seconds, shortened to leave the runner a margin of what it still allows."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60))


def _settle(cb, ctx, build_ids):
    """Poll BatchGetBuilds until every build has left IN_PROGRESS; returns builds by id."""
    delay = 2.0
    deadline = time.monotonic() + _budget_s(ctx, 600.0)
    while True:
        builds = {b["id"]: b for b in cb.batch_get_builds(ids=build_ids)["builds"]}
        if builds and all(b["buildStatus"] != "IN_PROGRESS" for b in builds.values()):
            return builds
        if time.monotonic() > deadline:
            states = {i: b["buildStatus"] for i, b in builds.items()}
            raise AssertionError(f"builds still running at the deadline: {states!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _stop_and_settle(cb, ctx, build_id):
    def undo():
        try:
            cb.stop_build(id=build_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
        _settle(cb, ctx, [build_id])

    return undo


def _keys(s3, bucket, prefix):
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(out)


def _body(s3, bucket, key):
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """An S3 artifact declared with no packaging defaults to NONE and uploads a folder of loose
    files, while a ZIP override on the same project uploads one archive holding those files.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ProjectArtifacts.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-cbpkg-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})

    role = ctx.unique_name("sim2real-cbpkg-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="build", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetBucketAcl", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}))

    name = ctx.unique_name("sim2real-cbpkg-")
    project = _make_project(cb, {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        "artifacts": {"type": "S3", "location": bucket, "name": "loose",
                      "namespaceType": "NONE", "encryptionDisabled": True},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 5,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    })
    ctx.on_cleanup(_ignore("ResourceNotFoundException")(lambda: cb.delete_project(name=name)))
    assert project["artifacts"].get("packaging") == "NONE", (
        f"CreateProject answered artifacts.packaging {project['artifacts'].get('packaging')!r}, expected 'NONE'")

    stored = cb.batch_get_projects(names=[name])["projects"]
    assert len(stored) == 1, f"BatchGetProjects returned {len(stored)} projects for one name"
    assert stored[0]["artifacts"].get("packaging") == "NONE", (
        f"BatchGetProjects reads artifacts.packaging {stored[0]['artifacts'].get('packaging')!r}, "
        "expected the default 'NONE'")

    loose_id = cb.start_build(projectName=name)["build"]["id"]
    ctx.on_cleanup(_stop_and_settle(cb, ctx, loose_id))
    zip_id = cb.start_build(projectName=name, artifactsOverride={
        "type": "S3", "location": bucket, "name": "packed.zip", "namespaceType": "NONE",
        "packaging": "ZIP", "encryptionDisabled": True})["build"]["id"]
    ctx.on_cleanup(_stop_and_settle(cb, ctx, zip_id))

    builds = _settle(cb, ctx, [loose_id, zip_id])
    for bid, label in ((loose_id, "default-packaging"), (zip_id, "ZIP override")):
        assert builds[bid]["buildStatus"] == "SUCCEEDED", (
            f"the {label} build ended {builds[bid]['buildStatus']!r}, expected SUCCEEDED")

    loose = _keys(s3, bucket, "loose")
    assert loose == ["loose/alpha.txt", "loose/nested/beta.txt"], (
        f"with packaging NONE the bucket holds {loose!r} under 'loose', expected the two files as a folder")
    assert _body(s3, bucket, "loose/alpha.txt").decode() == _ALPHA, "loose/alpha.txt bytes differ"
    assert _body(s3, bucket, "loose/nested/beta.txt").decode() == _BETA, "loose/nested/beta.txt bytes differ"
    assert builds[loose_id]["artifacts"]["location"] == f"arn:aws:s3:::{bucket}/loose", (
        f"the default-packaging build reports location {builds[loose_id]['artifacts']['location']!r}")

    packed = _keys(s3, bucket, "packed")
    assert packed == ["packed.zip"], f"with packaging ZIP the bucket holds {packed!r}, expected one archive"
    with zipfile.ZipFile(io.BytesIO(_body(s3, bucket, "packed.zip"))) as archive:
        members = sorted(n for n in archive.namelist() if not n.endswith("/"))
        assert members == ["alpha.txt", "nested/beta.txt"], f"the archive holds {members!r}"
        assert archive.read("nested/beta.txt").decode() == _BETA, "nested/beta.txt in the archive differs"

    again = cb.batch_get_projects(names=[name])["projects"][0]["artifacts"]
    assert again.get("packaging") == "NONE" and again.get("name") == "loose", (
        f"the ZIP override changed the project's artifacts to {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
