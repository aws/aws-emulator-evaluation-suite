"""deploy-databrew-project-over-missing-dataset-object-rejected-then-created."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-databrew-project-over-missing-dataset-object-rejected-then-created"
GROUP = "deploy"
SERVICES = ["cloudformation", "databrew"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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

_INPUT_KEY = "drops/turbines.csv"
_INPUT_CSV = "turbine,rpm\nT-07,1480\nT-12,1515\n"


def _template(names, with_project):
    """A bucket, a role reading it, a dataset over one key and a recipe; then the project."""
    resources = {
        "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": names["bucket"],
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "BlockPublicPolicy": True,
                "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
            },
        }},
        "Role": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]},
            "Policies": [{"PolicyName": "read-turbine-drops", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": [{"Fn::GetAtt": ["Bucket", "Arn"]},
                                 {"Fn::Sub": "${Bucket.Arn}/*"}],
                }],
            }}],
        }},
        "Dataset": {"Type": "AWS::DataBrew::Dataset", "Properties": {
            "Name": names["dataset"], "Format": "CSV",
            "Input": {"S3InputDefinition": {"Bucket": {"Ref": "Bucket"}, "Key": _INPUT_KEY}},
        }},
        "Recipe": {"Type": "AWS::DataBrew::Recipe", "Properties": {
            "Name": names["recipe"],
            "Steps": [{"Action": {"Operation": "LOWER_CASE",
                                  "Parameters": {"SourceColumn": "turbine"}}}],
        }},
    }
    if with_project:
        resources["Project"] = {"Type": "AWS::DataBrew::Project", "Properties": {
            "Name": names["project"],
            "DatasetName": {"Ref": "Dataset"},
            "RecipeName": {"Ref": "Recipe"},
            "RoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
        }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {"BucketRef": {"Value": {"Ref": "Bucket"}},
                    "RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}}},
    })


def _failures(cf, stack_id):
    """(logical id, reason) of every *_FAILED event of the stack, oldest first."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _empty_bucket(s3, bucket):
    """Delete every object so the stack can delete its bucket; a bucket already gone is done."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for key in keys:
        s3.delete_object(Bucket=bucket, Key=key)


def _listed_project_names(brew, name):
    return [p["Name"] for p in paginate(brew, "list_projects", "Projects") if p["Name"] == name]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack adding a DataBrew project over a dataset whose S3 object is missing is refused.

    DataBrew reads the object as the project's role; once it exists the identical update succeeds.
    """
    cf = ctx.client("cloudformation")
    brew = ctx.client("databrew")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfnbrew-pneg-")
    names = {
        "bucket": ctx.unique_name("sim2real-cfnbrew-pneg-in-"),
        "dataset": ctx.unique_name("sim2real-cfnbrew-pneg-ds-"),
        "recipe": ctx.unique_name("sim2real-cfnbrew-pneg-rcp-"),
        "project": ctx.unique_name("sim2real-cfnbrew-pneg-p-"),
    }
    project = names["project"]

    stack_id = create_stack(ctx, cf, stack, _template(names, with_project=False),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    out = stack_outputs(cf, stack_id)
    bucket = out["BucketRef"]
    ctx.on_cleanup(lambda b=bucket: _empty_bucket(s3, b))
    role_name = out["RoleArn"].rsplit("/", 1)[1]

    # The one broken thing: the dataset's key holds no object yet.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, with_project=True),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"project update over a missing object ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Project")
    got = handler_reason(reason, ctx.account, role_name, bucket)
    want = (
        "arn:aws:iam::<account>:role/<name> received an error when calling s3:GetObject for "
        f"location s3://<name>/{_INPUT_KEY}. Error: Not Found "
        "(Service: DataBrew, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
        "InvalidRequest",
    )
    want = (want[0].replace("arn:aws:", f"arn:{stack_id.split(':')[1]}:"), want[1])
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # Absent through DataBrew: no project by that name, and none listed.
    gone = ("ResourceNotFoundException", f"The project {project} wasn't found.")
    expect_error(lambda: brew.describe_project(Name=project), *gone)
    assert _listed_project_names(brew, project) == [], "the refused project is listed"

    # Restore the one thing; the identical update now creates the project over the same dataset.
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body=_INPUT_CSV.encode())
    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, with_project=True),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"the identical update after the upload ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    described = brew.describe_project(Name=project)
    bound = (described["DatasetName"], described["RecipeName"], described["RoleArn"])
    assert bound == (names["dataset"], names["recipe"], out["RoleArn"]), (
        f"the restored project binds {bound!r}"
    )
    listed = until(lambda: _listed_project_names(brew, project), bool)
    assert listed == [project], f"ListProjects found {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
