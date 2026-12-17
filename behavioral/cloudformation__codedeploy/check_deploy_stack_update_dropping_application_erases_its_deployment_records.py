"""deploy-stack-update-dropping-application-erases-its-deployment-records."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-update-dropping-application-erases-its-deployment-records"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy"]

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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with _expect_error; a success past the deadline fails.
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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific ----

_DONE = frozenset({"Succeeded", "Failed", "Stopped"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(marker: str) -> bytes:
    """A one-file Python package whose handler answers ``marker``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", f"def handler(event, context):\n    return {marker!r}\n")
    return buf.getvalue()


def _function_with_two_versions(ctx, prefix):
    """A function whose alias ``live`` points at version 1, with version 2 published beside it."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    role = ctx.unique_name(f"{prefix}-fnrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name(f"{prefix}-fn-")
    # A new role is assumable by Lambda only after IAM propagates it; that refusal is retried.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip("first")}, Timeout=3, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    first = lam.publish_version(FunctionName=fn)["Version"]
    lam.update_function_code(FunctionName=fn, ZipFile=_zip("second"))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    second = lam.publish_version(FunctionName=fn)["Version"]
    assert first != second, f"two code revisions published one version {first!r}"
    lam.create_alias(FunctionName=fn, Name="live", FunctionVersion=first)
    return fn, first, second


def _template(app, group, function_arn, with_codedeploy=True):
    """A service role for CodeDeploy and, optionally, a Lambda application and its group."""
    resources = {"DeployRole": {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
            "Action": "sts:AssumeRole"}]},
        "Policies": [{"PolicyName": "shift-alias", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow",
                "Action": ["lambda:GetAlias", "lambda:UpdateAlias", "lambda:GetFunction",
                           "lambda:GetProvisionedConcurrencyConfig"],
                "Resource": [function_arn, f"{function_arn}:*"]}]}}],
    }}}
    if with_codedeploy:
        resources["App"] = {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": app, "ComputePlatform": "Lambda"}}
        resources["Group"] = {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
            "ApplicationName": {"Ref": "App"},
            "DeploymentGroupName": group,
            "ServiceRoleArn": {"Fn::GetAtt": ["DeployRole", "Arn"]},
            "DeploymentConfigName": "CodeDeployDefault.LambdaAllAtOnce",
            "DeploymentStyle": {"DeploymentType": "BLUE_GREEN",
                                "DeploymentOption": "WITH_TRAFFIC_CONTROL"},
        }}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _wait_deployment(cd, deployment_id, timeout_s=300.0):
    """Poll GetDeployment every 2 s until a terminal status; return the deployment info."""
    deadline = time.monotonic() + timeout_s
    while True:
        info = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]
        if info["status"] in _DONE:
            return info
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment still {info['status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update that drops its CodeDeploy application erases the group and deployment records.

    Its deployment is listed and readable before the update; after it, every read refuses it.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/applications-delete.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    fn, first, second = _function_with_two_versions(ctx, "sim2real-xsvc-cdrec")
    function_arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]

    stack = ctx.unique_name("sim2real-xsvc-cdrec-stack-")
    app = ctx.unique_name("sim2real-xsvc-cdrec-app-")
    group = ctx.unique_name("sim2real-xsvc-cdrec-dg-")
    stack_id = create_stack(ctx, cf, stack, _template(app, group, function_arn),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )

    appspec = {"version": 0.0, "Resources": [{"target": {
        "Type": "AWS::Lambda::Function",
        "Properties": {"Name": fn, "Alias": "live",
                       "CurrentVersion": first, "TargetVersion": second}}}]}
    deployment_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": json.dumps(appspec)}},
    )["deploymentId"]
    info = _wait_deployment(cd, deployment_id)
    assert (info["status"], info["applicationName"], info["deploymentGroupName"]) == (
        "Succeeded", app, group), (
        f"deployment read {info['status']!r} in {info['applicationName']!r}/"
        f"{info['deploymentGroupName']!r}: {info.get('errorInformation')!r}"
    )
    listed = paginate(cd, "list_deployments", "deployments",
                      applicationName=app, deploymentGroupName=group)
    assert listed == [deployment_id], f"the group lists {len(listed)} deployment(s), wanted 1"
    held = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)
    assert held["deploymentGroupInfo"]["deploymentGroupName"] == group, (
        f"group reads {held['deploymentGroupInfo'].get('deploymentGroupName')!r}"
    )

    # The update keeps only the role, so CloudFormation deletes the group and the application.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_template(app, group, function_arn, with_codedeploy=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    left = sorted(r["LogicalResourceId"] for r in paginate(
        cf, "list_stack_resources", "StackResourceSummaries", StackName=stack_id))
    assert left == ["DeployRole"], f"stack still holds {left!r}"

    until_raises(lambda: cd.get_application(applicationName=app))
    got = _refusal(lambda: cd.get_application(applicationName=app))
    want = ("ApplicationDoesNotExistException", f"No application found for name: {app}")
    assert got == want, f"expected {want!r}, got {got!r}"
    got = _refusal(lambda: cd.get_deployment_group(applicationName=app, deploymentGroupName=group))
    want = ("ApplicationDoesNotExistException", f"No application found for name: {app}")
    assert got == want, f"expected {want!r}, got {got!r}"
    got = _refusal(lambda: cd.list_deployments(applicationName=app, deploymentGroupName=group))
    want = ("ApplicationDoesNotExistException", f"No application found for name: {app}")
    assert got == want, f"expected {want!r}, got {got!r}"
    until_raises(lambda: cd.get_deployment(deploymentId=deployment_id))
    got = _refusal(lambda: cd.get_deployment(deploymentId=deployment_id))
    want = ("DeploymentDoesNotExistException",
            f"The deployment {deployment_id} could not be found")
    assert got == want, f"expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
