"""deploy-sagemaker-mlflow-app-name-outside-pattern-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-mlflow-app-name-outside-pattern-rejected-and-rolled-back"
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


# ---- Check-specific: the artifact bucket, the template, then run(). ----

_APP_WAIT_S = 1500.0  # an MLflow App's create handler waits for the app to reach Created


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    """Delete every object the app may have written, then the bucket itself."""
    keys = [{"Key": o["Key"]} for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    for i in range(0, len(keys), 1000):
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys[i:i + 1000], "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _artifact_bucket(ctx, s3, bucket):
    """A private, tagged bucket for the app's artifact store; emptied and deleted last."""
    kw = {}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    })


def _template(app_name, role_name, bucket, window, label):
    """A role SageMaker assumes for the bucket alone, and the MLflow App storing artifacts there."""
    bucket_arn = {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}"}
    objects_arn = {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}/*"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "AppRole": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }]},
                "Policies": [{"PolicyName": "artifact-store", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [
                        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                         "Resource": bucket_arn},
                        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                         "Resource": objects_arn},
                    ]}}],
            }},
            "App": {"Type": "AWS::SageMaker::MlflowApp", "Properties": {
                "Name": app_name,
                "ArtifactStoreUri": f"s3://{bucket}/mlflow",
                "RoleArn": {"Fn::GetAtt": ["AppRole", "Arn"]},
                "ModelRegistrationMode": "AutoModelRegistrationDisabled",
                "WeeklyMaintenanceWindowStart": window,
                "Tags": [{"Key": "sim2real-mlflow-label", "Value": label}],
            }},
        },
        "Outputs": {
            "AppRef": {"Value": {"Ref": "App"}},
            "AppArn": {"Value": {"Fn::GetAtt": ["App", "Arn"]}},
            "AppId": {"Value": {"Fn::GetAtt": ["App", "MlflowAppId"]}},
            "AppVersion": {"Value": {"Fn::GetAtt": ["App", "MlflowVersion"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["AppRole", "Arn"]}},
        },
    })


_NAME_PATTERN = "^[a-zA-Z0-9](-*[a-zA-Z0-9]){0,255}$"
_STACK_REASON = (
    "Validation failed with 1 error(s). Call DescribeEvents to retrieve the full list of issues "
    "with resource and property details, resolve each error, then retry the operation."
)


def _apps_named(sm, name):
    """Every ListMlflowApps summary, across every page, carrying ``name``."""
    return [s for s in paginate(sm, "list_mlflow_apps", "Summaries") if s["Name"] == name]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudFormation refuses an MLflow App Name outside the type's pattern before provisioning.

    The stack rolls back with no app of that name, while the template that differs only in Name deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sagemaker-mlflowapp.html
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mlfneg-")
    good_name = ctx.unique_name("sim2real-mlfok-")
    # One role name for both stacks: the refused one is rolled back before it creates the role.
    role_name = ctx.unique_name("sim2real-mlfrole-")
    # An underscore is outside the documented Name pattern; everything else is the control's.
    bad_name = good_name.replace("-", "_")
    _artifact_bucket(ctx, s3, bucket)

    bad_stack = ctx.unique_name("sim2real-cfnmlfbad-")
    bad_id = create_stack(ctx, cf, bad_stack,
                          _template(bad_name, role_name, bucket,
                                    "Wed:04:00", "twin"),
                          Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, bad_id, timeout_s=_APP_WAIT_S)
    assert status == "ROLLBACK_COMPLETE", f"bad-name stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    stable = [r[:4] + r[5:] for r in rows]
    want = [("App", "PROPERTY_VALIDATION", "FAILED", "FAIL", "/Resources/App/Properties/Name")]
    assert stable == want, f"validation rows {rows!r}, expected {want!r} plus a pattern reason"
    shape = re.fullmatch(r"Property value \[(.+)\] does not match pattern: (.+)", rows[0][4])
    assert shape and shape.group(2) == _NAME_PATTERN, f"validation reason {rows[0][4]!r}"
    assert shape.group(1) == bad_name, "the validation reason quotes a value other than the Name"
    events = stack_events(cf, bad_id)
    reason = failed_reason(events, bad_stack)
    assert reason == _STACK_REASON, f"stack CREATE_FAILED reason {reason!r}"
    # Refused before provisioning: neither the role nor the app has any resource event.
    touched = decisive_rows(events, "AppRole", "App")
    assert touched == [], f"resources were provisioned for the refused template: {touched!r}"
    absent = _apps_named(sm, bad_name)
    assert absent == [], f"an app with the refused name is listed: {absent!r}"

    # Positive control: the same template with the same role name; only the Name differs.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnmlfok-"),
                           _template(good_name, role_name, bucket,
                                     "Wed:04:00", "twin"),
                           Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, good_id, timeout_s=_APP_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    listed = until(lambda: _apps_named(sm, good_name), bool)
    assert [(s["Arn"], s["Status"]) for s in listed] == [
        (stack_outputs(cf, good_id)["AppRef"], "Created")
    ], f"control app listing {listed!r}"
    delete_stack(cf, good_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
