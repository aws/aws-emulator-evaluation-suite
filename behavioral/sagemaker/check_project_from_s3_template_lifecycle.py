"""project-from-s3-template-lifecycle."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "project-from-s3-template-lifecycle"
GROUP = "state-machine"
SERVICES = ["sagemaker"]

_TEMPLATE = """AWSTemplateFormatVersion: "2010-09-09"
Description: Project stack holding one placeholder handle
Parameters:
  SageMakerProjectName:
    Type: String
    Default: unset
  SageMakerProjectId:
    Type: String
    Default: unset
Resources:
  Placeholder:
    Type: AWS::CloudFormation::WaitConditionHandle
"""
_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]{9,16}:[0-9]{12}:project/(?P<name>\S+)$")
_ID = re.compile(r"^[a-zA-Z0-9](-*[a-zA-Z0-9])*$")
_TERMINAL_CREATE = {"CreateCompleted", "CreateFailed"}


def _deadline(ctx, default_s: float, floor_s: float = 60.0) -> float:
    """A monotonic deadline inside the runner's remaining budget, never below ``floor_s``."""
    left = ctx.time_left()
    budget = default_s if left is None else max(floor_s, min(default_s, left - 60.0))
    return time.monotonic() + budget


def _wait_status(sm, name, terminal, deadline):
    pause = 2.0
    while True:
        desc = sm.describe_project(ProjectName=name)
        if desc["ProjectStatus"] in terminal:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"project still {desc['ProjectStatus']!r} at the deadline")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _delete_project(sm, name, deadline):
    """Delete the project and wait until it reads DeleteCompleted or is no longer found."""
    try:
        sm.delete_project(ProjectName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationException":
            raise
    pause = 2.0
    while True:
        try:
            desc = sm.describe_project(ProjectName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationException":
                return
            raise
        if desc["ProjectStatus"] == "DeleteCompleted":
            return
        if desc["ProjectStatus"] == "DeleteFailed":
            raise AssertionError(f"project {name!r} reached DeleteFailed")
        if time.monotonic() > deadline:
            raise AssertionError(f"project {name!r} still {desc['ProjectStatus']!r} after delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _listed(sm, name):
    pages = sm.get_paginator("list_projects").paginate(NameContains=name)
    return [p for page in pages for p in page["ProjectSummaryList"] if p["ProjectName"] == name]


def _delete_bucket(s3, bucket, key):
    try:
        s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A project built from a CloudFormation template in S3 reaches CreateCompleted, reads back
    its name, id, description, template provider and stack, and lists; deleted, it reads and
    lists as DeleteCompleted.
    """
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-prj-")
    key = "templates/project.yaml"
    name = ctx.unique_name("sim2real-prj-")[:32].rstrip("-")
    template_name = "placeholder-stack"
    description = "Project whose stack holds one placeholder handle"

    create_bucket = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_bucket["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket, key))
    s3.put_object(Bucket=bucket, Key=key, Body=_TEMPLATE.encode())
    url = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{key}"

    created = sm.create_project(
        ProjectName=name,
        ProjectDescription=description,
        TemplateProviders=[
            {"CfnTemplateProvider": {"TemplateName": template_name, "TemplateURL": url}}
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_project(sm, name, _deadline(ctx, 600.0)))
    arn, project_id = created["ProjectArn"], created["ProjectId"]
    m = _ARN.match(arn)
    assert m and m.group("name") == name, f"CreateProject returned ARN {arn!r} for {name!r}"
    assert _ID.match(project_id) and len(project_id) <= 20, f"ProjectId {project_id!r}"

    desc = _wait_status(sm, name, _TERMINAL_CREATE, _deadline(ctx, 600.0))
    assert desc["ProjectStatus"] == "CreateCompleted", (
        f"project ended in {desc['ProjectStatus']!r}, expected CreateCompleted"
    )
    got = (desc["ProjectArn"], desc["ProjectId"], desc["ProjectName"], desc.get("ProjectDescription"))
    assert got == (arn, project_id, name, description), f"DescribeProject read back {got!r}"
    providers = desc.get("TemplateProviderDetails") or []
    assert len(providers) == 1, f"TemplateProviderDetails was {providers!r}"
    cfn = providers[0].get("CfnTemplateProviderDetail") or {}
    assert (cfn.get("TemplateName"), cfn.get("TemplateURL")) == (template_name, url), (
        f"template provider read back as {cfn!r}"
    )
    stack = cfn.get("StackDetail") or {}
    assert project_id in stack.get("Name", "") and template_name in stack.get("Name", ""), (
        f"the project's stack is named {stack.get('Name')!r}"
    )

    listed = _listed(sm, name)
    assert [(p["ProjectId"], p["ProjectArn"], p["ProjectStatus"]) for p in listed] == [
        (project_id, arn, "CreateCompleted")
    ], f"ListProjects NameContains={name!r} returned {listed!r}"

    _delete_project(sm, name, _deadline(ctx, 600.0))
    after = sm.describe_project(ProjectName=name)
    assert (after["ProjectId"], after["ProjectStatus"]) == (project_id, "DeleteCompleted"), (
        f"after delete the project reads {after['ProjectId']!r} {after['ProjectStatus']!r}"
    )
    gone = [(p["ProjectId"], p["ProjectStatus"]) for p in _listed(sm, name)]
    assert gone == [(project_id, "DeleteCompleted")], f"after delete ListProjects shows {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
