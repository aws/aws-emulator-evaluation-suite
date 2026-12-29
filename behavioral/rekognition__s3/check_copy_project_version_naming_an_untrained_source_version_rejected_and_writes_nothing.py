"""copy-project-version-naming-an-untrained-source-version-rejected-and-writes-nothing."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-project-version-naming-an-untrained-source-version-rejected-and-writes-nothing"
GROUP = "custom-labels-copy"
SERVICES = ["rekognition", "s3"]

_PREFIX = "copies/"


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the copy was expected to be refused, yet it returned {answer!r}")


def _guarded(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _project_state(rek, name: str) -> str | None:
    """The project's Status, or None once DescribeProjects no longer lists it."""
    listed = rek.describe_projects(ProjectNames=[name])["ProjectDescriptions"]
    return listed[0]["Status"] if listed else None


def _drop_project(ctx, rek, arn: str, name: str) -> None:
    """Delete the project and wait until it no longer lists."""
    _guarded(lambda: rek.delete_project(ProjectArn=arn), "ResourceNotFoundException")()
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 20.0)))
    while _project_state(rek, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"project {name!r} still listed after its delete")
        time.sleep(2.0)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    """Remove whatever the bucket holds, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_project(ctx, rek, name: str) -> str:
    """Create a Custom Labels project, register its delete and wait for CREATED."""
    arn = rek.create_project(ProjectName=name, Tags={"sim2real": CHECK})["ProjectArn"]
    ctx.on_cleanup(lambda a=arn, n=name: _drop_project(ctx, rek, a, n))
    pattern = rf"arn:[^:]+:rekognition:{re.escape(ctx.region)}:{ctx.account}:project/{re.escape(name)}/\d+"
    assert re.fullmatch(pattern, arn), f"CreateProject returned an ARN of the wrong form: {arn!r}"
    deadline = time.monotonic() + 60.0
    while (state := _project_state(rek, name)) != "CREATED":
        if time.monotonic() > deadline:
            raise AssertionError(f"project {name!r} never reached CREATED; last {state!r}")
        time.sleep(1.0)
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyProjectVersion naming, in an existing project, a source version that was never trained
    is refused as not found, and neither a destination version nor an object under the output prefix
    appears; only this refusal is graded, not an accepted copy.

    Reference: https://docs.aws.amazon.com/rekognition/latest/APIReference/API_CopyProjectVersion.html
    """
    rek = ctx.client("rekognition")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-rek-copy-").lower().replace("_", "-")[:63]
    spec = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda b=bucket: _empty_bucket_then_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    source_name = ctx.unique_name("sim2real-rek-src")
    target_name = ctx.unique_name("sim2real-rek-dst")
    source_arn = _new_project(ctx, rek, source_name)
    target_arn = _new_project(ctx, rek, target_name)

    # Both projects exist and hold no version: the only missing piece is the source version.
    for arn in (source_arn, target_arn):
        held = rek.describe_project_versions(ProjectArn=arn)["ProjectVersionDescriptions"]
        assert held == [], f"a fresh project already holds versions: {held!r}"

    untrained = "never-trained"
    created_at = source_arn.rsplit("/", 1)[1]
    source_version_arn = f"{source_arn.rsplit('/', 1)[0]}/version/{untrained}/{created_at}"
    copy_name = "copied-version"
    got = _refusal(
        lambda: rek.copy_project_version(
            SourceProjectArn=source_arn,
            SourceProjectVersionArn=source_version_arn,
            DestinationProjectArn=target_arn,
            VersionName=copy_name,
            OutputConfig={"S3Bucket": bucket, "S3KeyPrefix": _PREFIX},
            Tags={"sim2real": CHECK},
        )
    )
    expected = ("ResourceNotFoundException", f"ProjectVersion {source_version_arn} does not exist")
    assert got == expected, f"copy of an untrained version: expected {expected!r}, got {got!r}"

    copies = rek.describe_project_versions(ProjectArn=target_arn, VersionNames=[copy_name])
    assert copies["ProjectVersionDescriptions"] == [], (
        f"the refused copy left a destination version: {copies['ProjectVersionDescriptions']!r}"
    )
    written = s3.list_objects_v2(Bucket=bucket, Prefix=_PREFIX).get("KeyCount")
    assert written == 0, f"the refused copy wrote {written!r} object(s) under {_PREFIX!r}"
    assert _project_state(rek, source_name) == "CREATED", "the source project left CREATED"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
