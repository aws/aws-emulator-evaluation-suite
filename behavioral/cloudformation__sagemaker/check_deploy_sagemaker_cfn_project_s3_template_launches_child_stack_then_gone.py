"""deploy-sagemaker-cfn-project-s3-template-launches-child-stack-then-gone."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-cfn-project-s3-template-launches-child-stack-then-gone"
GROUP = "deploy"
SERVICES = ["cloudformation", "sagemaker"]

# ---- CloudFormation helpers ----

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


# ---- Check-specific: the template, then run(). ----

_TEMPLATE_KEY = "project-templates/blank-workspace.json"
_TEMPLATE_NAME = "BlankWorkspace"
# A SageMaker project id: "p-" and a lower-case alphanumeric suffix, at most 20 characters.
_PROJECT_ID = re.compile(r"p-[a-z0-9]{1,18}")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except for ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _child_template():
    """The project's own template: the two parameters SageMaker passes, echoed as outputs."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "SageMakerProjectName": {"Type": "String"},
            "SageMakerProjectId": {"Type": "String"},
            "Stage": {"Type": "String"},
        },
        "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
        "Outputs": {
            "EchoName": {"Value": {"Ref": "SageMakerProjectName"}},
            "EchoStage": {"Value": {"Ref": "Stage"}},
        },
    })


def _outer_template(project, description, template_url, stage):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Project": {"Type": "AWS::SageMaker::Project", "Properties": {
            "ProjectName": project,
            "ProjectDescription": description,
            "TemplateProviderDetails": [{"CfnTemplateProviderDetail": {
                "TemplateName": _TEMPLATE_NAME,
                "TemplateURL": template_url,
                "Parameters": [{"Key": "Stage", "Value": stage}],
            }}],
            "Tags": [{"Key": "sim2real-project", "Value": project}],
        }}},
        "Outputs": {
            "ProjectRef": {"Value": {"Ref": "Project"}},
            "ProjectArn": {"Value": {"Fn::GetAtt": ["Project", "ProjectArn"]}},
            "ProjectId": {"Value": {"Fn::GetAtt": ["Project", "ProjectId"]}},
        },
    })


def _make_template_bucket(ctx, s3, bucket):
    """A private bucket holding the project template; deleted after everything that reads it."""
    kw = {}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key=_TEMPLATE_KEY, Body=_child_template().encode(),
                  ContentType="application/json",
                  Tagging="sagemaker%3Astudio-visibility=true")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_TEMPLATE_KEY),
                             "NoSuchBucket"))


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's SageMaker project reads back through SageMaker and launches its S3 template.

    The project's own stack carries the project name, id and parameter; deleting the outer stack
    removes the project and the project's stack.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cfnsmprj-")
    project = ctx.unique_name("sim2real-p-")
    stack = ctx.unique_name("sim2real-cfnsmprj-st-")
    description = f"workspace for {project}"
    stage = "beta"

    _make_template_bucket(ctx, s3, bucket)
    template_url = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{_TEMPLATE_KEY}"

    stack_id = create_stack(ctx, cf, stack, _outer_template(project, description, template_url,
                                                            stage), TimeoutInMinutes=15)
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref against an independent list by name, then the project's own read.
    listed = until(
        lambda: [p for p in paginate(sm, "list_projects", "ProjectSummaryList",
                                     NameContains=project)
                 if p["ProjectName"] == project],
        lambda rows: len(rows) == 1,
    )
    assert listed[0]["ProjectArn"] == out["ProjectRef"], (
        f"ListProjects ARN {listed[0]['ProjectArn']!r} != Ref {out['ProjectRef']!r}"
    )
    desc = sm.describe_project(ProjectName=project)
    assert _PROJECT_ID.fullmatch(desc["ProjectId"] or ""), (
        f"ProjectId {desc['ProjectId']!r} is not a SageMaker project id"
    )
    want_arn = f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:project/{project}"
    assert (out["ProjectRef"], out["ProjectArn"], desc["ProjectArn"]) == (want_arn,) * 3, (
        f"Ref {out['ProjectRef']!r}, GetAtt {out['ProjectArn']!r}, describe "
        f"{desc['ProjectArn']!r}, expected {want_arn!r}"
    )
    assert out["ProjectId"] == desc["ProjectId"] == listed[0]["ProjectId"], (
        f"GetAtt ProjectId {out['ProjectId']!r}, describe {desc['ProjectId']!r}, "
        f"list {listed[0]['ProjectId']!r}"
    )
    got = (desc["ProjectName"], desc.get("ProjectDescription"), desc["ProjectStatus"])
    assert got == (project, description, "CreateCompleted"), f"project reads {got!r}"
    providers = desc.get("TemplateProviderDetails", [])
    assert len(providers) == 1, f"TemplateProviderDetails {providers!r}"
    detail = providers[0]["CfnTemplateProviderDetail"]
    got = (detail["TemplateName"], detail["TemplateURL"], detail.get("Parameters"))
    want = (_TEMPLATE_NAME, template_url, [{"Key": "Stage", "Value": stage}])
    assert got == want, f"template provider reads {got!r}, expected {want!r}"
    project_tags = {t["Key"]: t["Value"]
                    for t in paginate(sm, "list_tags", "Tags", ResourceArn=desc["ProjectArn"])}
    assert project_tags.get("sim2real-project") == project, f"project tags {project_tags!r}"

    # The project's own stack, read through CloudFormation by the id SageMaker reports.
    child_id = detail.get("StackDetail", {}).get("Id") or ""
    child_arn = re.compile(
        rf"arn:{re.escape(partition)}:cloudformation:{re.escape(ctx.region)}:"
        rf"{re.escape(ctx.account)}:stack/(?P<name>[A-Za-z][-A-Za-z0-9]*)/{_UUID}"
    )
    child_match = child_arn.fullmatch(child_id)
    assert child_match, f"StackDetail {detail.get('StackDetail')!r} names no stack id"
    # The project deletes its own stack; this net runs the outer delete first, then that stack's.
    ctx.on_cleanup(lambda cid=child_id: (delete_stack(cf, stack_id), delete_stack(cf, cid)))
    child = cf.describe_stacks(StackName=child_id)["Stacks"][0]
    assert (child["StackId"], child["StackName"]) == (child_id, child_match["name"]), (
        f"project stack reads id/name {child['StackId']!r}/{child['StackName']!r}"
    )
    params = {p["ParameterKey"]: p["ParameterValue"] for p in child.get("Parameters", [])}
    assert params == {"SageMakerProjectName": project, "SageMakerProjectId": desc["ProjectId"],
                      "Stage": stage}, f"project stack parameters {params!r}"
    child_out = {o["OutputKey"]: o["OutputValue"] for o in child.get("Outputs", [])}
    assert (child["StackStatus"], child_out) == (
        "CREATE_COMPLETE", {"EchoName": project, "EchoStage": stage}
    ), f"project stack {child['StackStatus']!r} with outputs {child_out!r}"

    delete_stack(cf, stack_id)
    # A deleted project stays readable by name, settled at DeleteCompleted with its stack's status.
    gone = until(lambda: sm.describe_project(ProjectName=project),
                 lambda d: d["ProjectStatus"] == "DeleteCompleted", timeout_s=300.0)
    gone_stack = gone["TemplateProviderDetails"][0]["CfnTemplateProviderDetail"]["StackDetail"]
    got = (gone["ProjectArn"], gone["ProjectId"], gone_stack["Id"], gone_stack["StatusMessage"])
    assert got == (want_arn, desc["ProjectId"], child_id, "DeleteCompleted"), (
        f"deleted project reads {got!r}"
    )
    child_status = wait_stack(cf, child_id, {"DELETE_COMPLETE"}, timeout_s=300.0)
    assert child_status == "DELETE_COMPLETE", f"project stack ended {child_status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
