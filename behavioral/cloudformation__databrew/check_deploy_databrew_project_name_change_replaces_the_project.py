"""deploy-databrew-project-name-change-replaces-the-project."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-databrew-project-name-change-replaces-the-project"
GROUP = "deploy"
SERVICES = ["cloudformation", "databrew"]

# CloudFormation helpers.

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")



# ---- Check-specific: the template, then run(). ----

_SOURCE_KEY = "tides/gauges.csv"
_SOURCE_CSV = "gauge,level_m\npier-a,1.8\npier-b,2.4\nquay-c,0.9\n"


def _stack_template(names, project=None):
    """Bucket, reader role, dataset and two recipes; ``project`` = (name, recipe logical id)."""
    resources = {
        "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": names["bucket"],
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "BlockPublicPolicy": True,
                "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
            },
        }},
        "ReaderRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]},
            "Policies": [{"PolicyName": "read-gauge-levels", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject"],
                    "Resource": [{"Fn::GetAtt": ["Bucket", "Arn"]},
                                 {"Fn::Join": ["", [{"Fn::GetAtt": ["Bucket", "Arn"]}, "/*"]]}],
                }],
            }}],
        }},
        "Gauges": {"Type": "AWS::DataBrew::Dataset", "Properties": {
            "Name": names["dataset"], "Format": "CSV",
            "Input": {"S3InputDefinition": {"Bucket": {"Ref": "Bucket"}, "Key": _SOURCE_KEY}},
        }},
        "FirstRecipe": {"Type": "AWS::DataBrew::Recipe", "Properties": {
            "Name": names["recipe_first"],
            "Steps": [{"Action": {"Operation": "UPPER_CASE",
                                  "Parameters": {"SourceColumn": "gauge"}}}],
        }},
        "SecondRecipe": {"Type": "AWS::DataBrew::Recipe", "Properties": {
            "Name": names["recipe_second"],
            "Steps": [{"Action": {"Operation": "LOWER_CASE",
                                  "Parameters": {"SourceColumn": "gauge"}}}],
        }},
    }
    outputs = {"RoleArn": {"Value": {"Fn::GetAtt": ["ReaderRole", "Arn"]}}}
    if project is not None:
        project_name, recipe_id = project
        resources["Workbench"] = {"Type": "AWS::DataBrew::Project", "Properties": {
            "Name": project_name,
            "DatasetName": {"Ref": "Gauges"},
            "RecipeName": {"Ref": recipe_id},
            "RoleArn": {"Fn::GetAtt": ["ReaderRole", "Arn"]},
            "Sample": {"Type": "FIRST_N", "Size": 25},
        }}
        outputs["WorkbenchRef"] = {"Value": {"Ref": "Workbench"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _missing(name):
    return ("ResourceNotFoundException", f"The project {name} wasn't found.")


def _listed(brew, *names):
    """Which of ``names`` ListProjects returns, across every page."""
    return sorted(p["Name"] for p in paginate(brew, "list_projects", "Projects")
                  if p["Name"] in names)


def _physical_id(cf, stack_id):
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Workbench"
    )["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming an AWS::DataBrew::Project in a stack update replaces it: Name is create-only.

    The update creates the project under the new name, deletes the old one, and DataBrew serves
    only the new name afterwards; deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    brew = ctx.client("databrew")
    s3 = ctx.client("s3")
    names = {
        "bucket": ctx.unique_name("sim2real-xsvc-brewren-").lower(),
        "dataset": ctx.unique_name("sim2real-xsvc-brewren-ds-"),
        "recipe_first": ctx.unique_name("sim2real-xsvc-brewren-r1-"),
        "recipe_second": ctx.unique_name("sim2real-xsvc-brewren-r2-"),
    }
    first = ctx.unique_name("sim2real-xsvc-brewren-p1-")
    second = ctx.unique_name("sim2real-xsvc-brewren-p2-")

    stack_name = ctx.unique_name("sim2real-xsvc-brewren-st-")
    stack_id = create_stack(ctx, cf, stack_name, _stack_template(names),
                            Capabilities=["CAPABILITY_IAM"])
    assert re.fullmatch(rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stack/{re.escape(stack_name)}/[0-9a-f-]+", stack_id), (
        "StackId is not a stack ARN in this account and Region naming the stack"
    )
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"base stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    role_arn = stack_outputs(cf, stack_id)["RoleArn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/.+", role_arn), (
        "RoleArn output is not an IAM role ARN in this account"
    )
    # A project reads its dataset's object when it is created, so the object goes in first.
    s3.put_object(Bucket=names["bucket"], Key=_SOURCE_KEY, Body=_SOURCE_CSV.encode())
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=names["bucket"], Key=_SOURCE_KEY), "NoSuchBucket"))

    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_stack_template(names, (first, "FirstRecipe")))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"project-adding update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["WorkbenchRef"] == first, "Ref is not the first name"
    before = brew.describe_project(Name=first)
    assert (before["Name"], before["RecipeName"]) == (first, names["recipe_first"]), (
        f"first project reads {before!r}"
    )
    partition = stack_id.split(":")[1]
    first_arn = f"arn:{partition}:databrew:{ctx.region}:{ctx.account}:project/{first}"
    assert before["ResourceArn"] == first_arn, f"first ResourceArn {before['ResourceArn']!r}"

    # Rename, moving to the other recipe: a recipe serves one project at a time, and the new
    # project exists before the old one is deleted.
    update_started = len(stack_events(cf, stack_id))
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_stack_template(names, (second, "SecondRecipe")))
    status = wait_stack(cf, stack_id)
    rows = stack_events(cf, stack_id)[update_started:]
    assert status == "UPDATE_COMPLETE", f"rename update ended {status!r}: {decisive_rows(rows)!r}"

    # Replacement, not an in-place rename: the logical resource now has the new physical id, and
    # the old physical id was deleted during this update's cleanup.
    assert _physical_id(cf, stack_id) == second, "Workbench physical id is not the new name"
    assert stack_outputs(cf, stack_id)["WorkbenchRef"] == second, "Ref is not the new name"
    deleted = [(e["PhysicalResourceId"], e["ResourceStatus"]) for e in rows
               if e["LogicalResourceId"] == "Workbench"
               and e["ResourceStatus"] == "DELETE_COMPLETE"]
    assert deleted == [(first, "DELETE_COMPLETE")], f"Workbench delete rows {deleted!r}"

    after = brew.describe_project(Name=second)
    got = {k: after.get(k) for k in ("Name", "ResourceArn", "DatasetName", "RecipeName",
                                     "RoleArn", "Sample")}
    want = {"Name": second, "ResourceArn": first_arn.replace(first, second),
            "DatasetName": names["dataset"], "RecipeName": names["recipe_second"],
            "RoleArn": role_arn,
            "Sample": {"Type": "FIRST_N", "Size": 25}}
    assert got == want, f"replacement project reads {got!r}, expected {want!r}"
    listed = until(lambda: _listed(brew, first, second), lambda got: got == [second])
    assert listed == [second], f"ListProjects holds {listed!r}"
    expect_error(lambda: brew.describe_project(Name=first), *_missing(first))

    # The stack's bucket must be empty before the stack can delete it.
    s3.delete_object(Bucket=names["bucket"], Key=_SOURCE_KEY)
    delete_stack(cf, stack_id)
    until_raises(lambda: brew.describe_project(Name=second))
    expect_error(lambda: brew.describe_project(Name=second), *_missing(second))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
