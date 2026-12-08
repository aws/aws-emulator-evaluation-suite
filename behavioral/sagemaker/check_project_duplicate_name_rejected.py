"""project-duplicate-name-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "project-duplicate-name-rejected"
GROUP = "uniqueness"
SERVICES = ["sagemaker"]

_TEMPLATE = """AWSTemplateFormatVersion: "2010-09-09"
Description: Stack with a single wait condition handle
Parameters:
  SageMakerProjectName:
    Type: String
    Default: none
  SageMakerProjectId:
    Type: String
    Default: none
Resources:
  Handle:
    Type: AWS::CloudFormation::WaitConditionHandle
"""


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(60.0, min(cap_s, left - 90.0)))


def _error_code(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settled(sm, name, until):
    """Poll DescribeProject until the status leaves the in-progress states."""
    pause = 2.0
    while True:
        status = sm.describe_project(ProjectName=name)["ProjectStatus"]
        if not status.endswith("InProgress") and status != "Pending":
            return status
        if time.monotonic() > until:
            raise AssertionError(f"project {name!r} still {status!r} at the deadline")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _remove(sm, name, until):
    """DeleteProject, then wait for DeleteCompleted; a name never created is already gone."""
    try:
        sm.delete_project(ProjectName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationException":
            return
        raise
    status = _settled(sm, name, until)
    if status != "DeleteCompleted":
        raise AssertionError(f"deleting project {name!r} ended in {status!r}")


def _drop_bucket(s3, bucket, key):
    try:
        s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProject with the name of a live project is refused and leaves that project as it
    was, while the same request under a fresh name creates a second project.
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-dup-")
    key = "stack.yaml"
    first = ctx.unique_name("sim2real-dup-")[:32].rstrip("-")
    second = ctx.unique_name("sim2real-dup-")[:32].rstrip("-")

    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket, key))
    s3.put_object(Bucket=bucket, Key=key, Body=_TEMPLATE.encode())
    providers = [
        {
            "CfnTemplateProvider": {
                "TemplateName": "handle",
                "TemplateURL": f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}",
            }
        }
    ]

    def create(project_name, text):
        return sm.create_project(
            ProjectName=project_name, ProjectDescription=text, TemplateProviders=providers,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    original = create(first, "original")
    ctx.on_cleanup(lambda: _remove(sm, first, _budget(ctx, 600.0)))
    status = _settled(sm, first, _budget(ctx, 600.0))
    assert status == "CreateCompleted", f"the original project ended in {status!r}"

    code, message = _error_code(lambda: create(first, "duplicate"))
    assert code == "ValidationException", (
        f"a second CreateProject named {first!r} answered {code!r}: {message!r}"
    )
    assert message.startswith("Project already exists: arn:") and message.endswith(
        f":project/{first}"
    ), f"a second CreateProject named {first!r} was refused with {message!r}"

    kept = sm.describe_project(ProjectName=first)
    seen = (kept["ProjectId"], kept.get("ProjectDescription"), kept["ProjectStatus"])
    assert seen == (original["ProjectId"], "original", "CreateCompleted"), (
        f"after the refused create the original reads {seen!r}"
    )
    pages = sm.get_paginator("list_projects").paginate(NameContains=first)
    same = [p["ProjectId"] for page in pages for p in page["ProjectSummaryList"]
            if p["ProjectName"] == first]
    assert same == [original["ProjectId"]], f"ListProjects holds {same!r} under {first!r}"

    twin = create(second, "duplicate")
    ctx.on_cleanup(lambda: _remove(sm, second, _budget(ctx, 600.0)))
    assert twin["ProjectId"] != original["ProjectId"], (
        f"the fresh name reused ProjectId {twin['ProjectId']!r}"
    )
    status = _settled(sm, second, _budget(ctx, 600.0))
    assert status == "CreateCompleted", f"the same request under a fresh name ended in {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
