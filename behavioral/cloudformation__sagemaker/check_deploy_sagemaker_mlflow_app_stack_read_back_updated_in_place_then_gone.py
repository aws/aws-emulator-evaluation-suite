"""deploy-sagemaker-mlflow-app-stack-read-back-updated-in-place-then-gone."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sagemaker-mlflow-app-stack-read-back-updated-in-place-then-gone"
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


# ---- Check-specific: the artifact bucket, the template, then run(). ----

_APP_WAIT_S = 1500.0  # an MLflow App's create handler waits for the app to reach Created
_GONE_WAIT_S = 600.0  # bound on the deleted app reaching its terminal Deleted state
_DELETED_REFUSAL = ("ValidationException", "Can't update Mlflow App in the state (DELETED).")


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


def _listed(sm, arn):
    """The ListMlflowApps summaries, across every page, whose Arn is ``arn``."""
    return [s for s in paginate(sm, "list_mlflow_apps", "Summaries") if s["Arn"] == arn]


def _app_tags(sm, arn):
    return {t["Key"]: t["Value"] for t in paginate(sm, "list_tags", "Tags", ResourceArn=arn)}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stack's AWS::SageMaker::MlflowApp is the app SageMaker describes, lists and tags.

    An in-place stack update changes the window and tag on the same app, which also accepts a
    direct update; deleting the stack leaves the app Deleted in both reads and refusing an update.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sagemaker-mlflowapp.html
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfnmlf-")
    app_name = ctx.unique_name("sim2real-mlfapp-")
    role_name = ctx.unique_name("sim2real-mlfrole-")
    bucket = ctx.unique_name("sim2real-mlfstore-")

    _artifact_bucket(ctx, s3, bucket)
    stack_id = create_stack(ctx, cf, stack, _template(app_name, role_name, bucket, "Tue:03:30", "one"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_APP_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    assert out["RoleArn"] == role_arn, f"GetAtt AppRole.Arn {out['RoleArn']!r}, expected {role_arn!r}"
    assert re.fullmatch(r"\d+(\.\d+)+", out["AppVersion"]), (
        f"GetAtt MlflowVersion {out['AppVersion']!r} is not a dotted version"
    )
    arn = f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:mlflow-app/{out['AppId']}"
    assert (out["AppRef"], out["AppArn"]) == (arn, arn), (
        f"Ref {out['AppRef']!r} and GetAtt Arn {out['AppArn']!r}, expected {arn!r}"
    )

    # Ref against an independent, paginated listing, polled until the app appears.
    listed = until(lambda: _listed(sm, arn), bool)
    assert [(s["Name"], s["Status"]) for s in listed] == [(app_name, "Created")], (
        f"ListMlflowApps rows for the Ref: {listed!r}"
    )

    app = sm.describe_mlflow_app(Arn=out["AppRef"])
    got = {k: app.get(k) for k in ("Arn", "Name", "ArtifactStoreUri", "RoleArn",
                                   "ModelRegistrationMode", "WeeklyMaintenanceWindowStart",
                                   "Status", "MlflowVersion")}
    want = {"Arn": arn, "Name": app_name, "ArtifactStoreUri": f"s3://{bucket}/mlflow",
            "RoleArn": role_arn, "ModelRegistrationMode": "AutoModelRegistrationDisabled",
            "WeeklyMaintenanceWindowStart": "Tue:03:30", "Status": "Created",
            "MlflowVersion": out["AppVersion"]}
    assert got == want, f"DescribeMlflowApp {got!r}, expected {want!r}"
    app_tags = until(lambda: _app_tags(sm, arn), lambda t: "sim2real-mlflow-label" in t)
    assert app_tags == {"sim2real": stack, "sim2real-mlflow-label": "one"}, f"tags {app_tags!r}"

    # In place: the window and the tag change on the same app (same Arn, same CreationTime).
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_NAMED_IAM"],
                    TemplateBody=_template(app_name, role_name, bucket, "Fri:22:15", "two"))
    status = wait_stack(cf, stack_id, timeout_s=_APP_WAIT_S)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'App')!r}"
    )
    assert stack_outputs(cf, stack_id)["AppRef"] == arn, "the in-place update replaced the app"
    after = sm.describe_mlflow_app(Arn=arn)
    moved = (after["WeeklyMaintenanceWindowStart"], after["CreationTime"], after["Name"])
    assert moved == ("Fri:22:15", app["CreationTime"], app_name), (
        f"after the update the app reads window/created/name {moved!r}"
    )
    app_tags = until(lambda: _app_tags(sm, arn),
                     lambda t: t.get("sim2real-mlflow-label") == "two")
    assert app_tags == {"sim2real": stack, "sim2real-mlflow-label": "two"}, f"tags {app_tags!r}"

    # Positive control for the refusal below: the live app accepts a direct update that reads back.
    direct = sm.update_mlflow_app(Arn=arn, WeeklyMaintenanceWindowStart="Sat:01:00")
    assert direct["Arn"] == arn, f"UpdateMlflowApp returned Arn {direct['Arn']!r}, expected {arn!r}"
    settled = until(lambda: sm.describe_mlflow_app(Arn=arn),
                    lambda a: a["Status"] != "Updating", timeout_s=_APP_WAIT_S)
    read = (settled["Status"], settled["WeeklyMaintenanceWindowStart"])
    assert read == ("Updated", "Sat:01:00"), f"after UpdateMlflowApp the app reads {read!r}"

    # Deleting the stack leaves the app in its terminal Deleted state, listed as such, and a
    # Deleted app refuses an update.
    delete_stack(cf, stack_id)
    final = until(lambda: sm.describe_mlflow_app(Arn=arn)["Status"], lambda st: st == "Deleted",
                  timeout_s=_GONE_WAIT_S)
    assert final == "Deleted", f"DescribeMlflowApp after the stack delete: {final!r}"
    rows = until(lambda: [(s["Name"], s["Status"]) for s in _listed(sm, arn)],
                 lambda r: r == [(app_name, "Deleted")], timeout_s=_GONE_WAIT_S)
    assert rows == [(app_name, "Deleted")], f"ListMlflowApps after the stack delete: {rows!r}"
    expect_error(lambda: sm.update_mlflow_app(Arn=arn, WeeklyMaintenanceWindowStart="Sun:02:45"),
                 *_DELETED_REFUSAL)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
