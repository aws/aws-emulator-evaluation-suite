"""deploy-databrew-project-sample-size-over-5000-rejected-then-created."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-databrew-project-sample-size-over-5000-rejected-then-created"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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

_SOURCE_KEY = "orchard/harvest.csv"
_SOURCE_CSV = "row,crates\nw1,14\nw2,9\ne1,22\n"
_SIZE_MAX = 5000


def _base_template(names):
    """Bucket, reader role, dataset and one recipe per project stack."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": names["bucket"],
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "BlockPublicPolicy": True,
                "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
            },
        }},
        "HarvestReader": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]},
            "Policies": [{"PolicyName": "read-harvest", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject"],
                    "Resource": [{"Fn::GetAtt": ["Bucket", "Arn"]},
                                 {"Fn::Join": ["", [{"Fn::GetAtt": ["Bucket", "Arn"]}, "/*"]]}],
                }],
            }}],
        }},
        "Harvest": {"Type": "AWS::DataBrew::Dataset", "Properties": {
            "Name": names["dataset"], "Format": "CSV",
            "Input": {"S3InputDefinition": {"Bucket": {"Ref": "Bucket"}, "Key": _SOURCE_KEY}},
        }},
        "AtMaxRecipe": {"Type": "AWS::DataBrew::Recipe", "Properties": {
            "Name": names["recipe_ok"],
            "Steps": [{"Action": {"Operation": "UPPER_CASE", "Parameters": {"SourceColumn": "row"}}}],
        }},
        "OverMaxRecipe": {"Type": "AWS::DataBrew::Recipe", "Properties": {
            "Name": names["recipe_over"],
            "Steps": [{"Action": {"Operation": "UPPER_CASE", "Parameters": {"SourceColumn": "row"}}}],
        }},
    }, "Outputs": {"RoleArn": {"Value": {"Fn::GetAtt": ["HarvestReader", "Arn"]}}}})


def _project_template(project, dataset, recipe, role_arn, size):
    """One project over the base stack's dataset, sampling the last ``size`` rows."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Sampler": {"Type": "AWS::DataBrew::Project", "Properties": {
            "Name": project, "DatasetName": dataset, "RecipeName": recipe, "RoleArn": role_arn,
            "Sample": {"Type": "LAST_N", "Size": size},
        }},
    }, "Outputs": {"SamplerRef": {"Value": {"Ref": "Sampler"}}}})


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


def _assert_stack_id(ctx, stack_id, stack_name):
    """CreateStack's StackId is a stack ARN in this account and Region that names the stack."""
    assert re.fullmatch(rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stack/{re.escape(stack_name)}/[0-9a-f-]+", stack_id), (
        f"StackId of {stack_name} is not a stack ARN in this account and Region"
    )


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::DataBrew::Project sampling 5001 rows fails its create with InvalidRequest and
    rolls back, leaving no project, while the same template sampling 5000 rows deploys.
    """
    cf = ctx.client("cloudformation")
    brew = ctx.client("databrew")
    s3 = ctx.client("s3")
    names = {
        "bucket": ctx.unique_name("sim2real-xsvc-brewsmp-").lower(),
        "dataset": ctx.unique_name("sim2real-xsvc-brewsmp-ds-"),
        "recipe_ok": ctx.unique_name("sim2real-xsvc-brewsmp-rok-"),
        "recipe_over": ctx.unique_name("sim2real-xsvc-brewsmp-rov-"),
    }
    at_max = ctx.unique_name("sim2real-xsvc-brewsmp-pok-")
    over_max = ctx.unique_name("sim2real-xsvc-brewsmp-pov-")

    base_name = ctx.unique_name("sim2real-xsvc-brewsmp-base-")
    base_id = create_stack(ctx, cf, base_name, _base_template(names),
                           Capabilities=["CAPABILITY_IAM"])
    _assert_stack_id(ctx, base_id, base_name)
    status = wait_stack(cf, base_id)
    assert status == "CREATE_COMPLETE", (
        f"base stack ended {status!r}: {decisive_rows(stack_events(cf, base_id))!r}"
    )
    # A project reads its dataset's object when it is created, so the object goes in first.
    s3.put_object(Bucket=names["bucket"], Key=_SOURCE_KEY, Body=_SOURCE_CSV.encode())
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=names["bucket"], Key=_SOURCE_KEY), "NoSuchBucket"))
    role_arn = stack_outputs(cf, base_id)["RoleArn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/.+", role_arn), (
        "RoleArn output is not an IAM role ARN in this account"
    )

    over_name = ctx.unique_name("sim2real-xsvc-brewsmp-over-")
    over_id = create_stack(ctx, cf, over_name,
                           _project_template(over_max, names["dataset"], names["recipe_over"],
                                             role_arn, _SIZE_MAX + 1))
    _assert_stack_id(ctx, over_id, over_name)
    status = wait_stack(cf, over_id)
    events = stack_events(cf, over_id)
    assert status == "ROLLBACK_COMPLETE", f"over-max stack ended {status!r}"
    rows = decisive_rows(events, "Sampler")
    assert rows == [("Sampler", "CREATE_FAILED"), ("Sampler", "DELETE_COMPLETE")], (
        f"Sampler rows {rows!r}"
    )
    code = handler_reason(failed_reason(events, "Sampler"), ctx.account, over_max)[1]
    assert code == "InvalidRequest", f"HandlerErrorCode {code!r}"
    missing = ("ResourceNotFoundException", f"The project {over_max} wasn't found.")
    expect_error(lambda: brew.describe_project(Name=over_max), *missing)

    ok_name = ctx.unique_name("sim2real-xsvc-brewsmp-ok-")
    ok_id = create_stack(ctx, cf, ok_name,
                         _project_template(at_max, names["dataset"], names["recipe_ok"],
                                           role_arn, _SIZE_MAX))
    _assert_stack_id(ctx, ok_id, ok_name)
    status = wait_stack(cf, ok_id)
    assert status == "CREATE_COMPLETE", (
        f"at-max stack ended {status!r}: {decisive_rows(stack_events(cf, ok_id))!r}"
    )
    assert stack_outputs(cf, ok_id)["SamplerRef"] == at_max, "Ref is not the project name"
    project = brew.describe_project(Name=at_max)
    got = {k: project.get(k) for k in ("Name", "DatasetName", "RecipeName", "RoleArn", "Sample")}
    want = {"Name": at_max, "DatasetName": names["dataset"], "RecipeName": names["recipe_ok"],
            "RoleArn": role_arn, "Sample": {"Type": "LAST_N", "Size": _SIZE_MAX}}
    assert got == want, f"at-max project reads {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
