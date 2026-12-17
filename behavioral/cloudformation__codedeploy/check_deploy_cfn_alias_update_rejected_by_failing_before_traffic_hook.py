"""deploy-cfn-alias-update-rejected-by-failing-before-traffic-hook."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-alias-update-rejected-by-failing-before-traffic-hook"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy", "lambda"]

_ENDED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED",
})

_APP_CODE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'v': os.environ['AWS_LAMBDA_FUNCTION_VERSION'], 'rel': '%s', 'healthy': %s}\n"
)

# The pre-traffic hook invokes the newest published version, the one the update is shifting the
# alias to, and reports Failed unless it answers healthy; an error reports Failed too.
_HOOK_CODE = """import json
import os
import boto3

deploy = boto3.client('codedeploy')
functions = boto3.client('lambda')


def handler(event, context):
    verdict = 'Failed'
    try:
        name = os.environ['UNDER_TEST']
        pages = functions.get_paginator('list_versions_by_function').paginate(FunctionName=name)
        newest = max(int(v['Version']) for p in pages for v in p['Versions']
                     if v['Version'] != '$LATEST')
        out = functions.invoke(FunctionName=name, Qualifier=str(newest), Payload=b'{}')
        if json.loads(out['Payload'].read()).get('healthy') is True:
            verdict = 'Succeeded'
    finally:
        deploy.put_lifecycle_event_hook_execution_status(
            deploymentId=event['DeploymentId'],
            lifecycleEventHookExecutionId=event['LifecycleEventHookExecutionId'],
            status=verdict)
    return verdict
"""


def _deadline_cap(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 150.0))


def _status_of(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _await_stack(cf, stack_id, timeout_s, ends=_ENDED):
    """Read the stack, backing off from 2 s to 10 s, until its status is in ``ends``."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        status = _status_of(cf, stack_id)
        if status in ends:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _drop_stack(cf, stack_id):
    """Let any update finish, delete the stack, and raise unless it reaches DELETE_COMPLETE."""
    status = _status_of(cf, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _await_stack(cf, stack_id, 600.0)
    cf.delete_stack(StackName=stack_id)
    status = _await_stack(cf, stack_id, 600.0, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _stack_template(n, rel, healthy, versions, points_to):
    """App function, its versions, a hook-guarded alias, and the CodeDeploy app and group."""
    lambda_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    group_arn = {"Fn::Sub": "arn:${AWS::Partition}:codedeploy:${AWS::Region}:${AWS::AccountId}"
                            ":deploymentgroup:${App}/*"}
    resources = {
        "AppRole": {"Type": "AWS::IAM::Role",
                    "Properties": {"AssumeRolePolicyDocument": lambda_trust}},
        "AppFn": {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": n["fn"], "Runtime": "python3.12", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["AppRole", "Arn"]}, "MemorySize": 128, "Timeout": 10,
            "Code": {"ZipFile": _APP_CODE % (rel, healthy)}}},
        "HookRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": lambda_trust,
            "Policies": [{"PolicyName": "pre-traffic-test", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow",
                     "Action": "codedeploy:PutLifecycleEventHookExecutionStatus",
                     "Resource": group_arn},
                    {"Effect": "Allow", "Action": "lambda:ListVersionsByFunction",
                     "Resource": {"Fn::GetAtt": ["AppFn", "Arn"]}},
                    {"Effect": "Allow", "Action": "lambda:InvokeFunction",
                     "Resource": {"Fn::Sub": "${AppFn.Arn}:*"}}]}}]}},
        "HookFn": {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": n["hook"], "Runtime": "python3.12", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["HookRole", "Arn"]}, "MemorySize": 128, "Timeout": 30,
            "Environment": {"Variables": {"UNDER_TEST": {"Ref": "AppFn"}}},
            "Code": {"ZipFile": _HOOK_CODE}}},
        "CdRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "alias-and-hook", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow",
                     "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                                "lambda:GetProvisionedConcurrencyConfig"],
                     "Resource": [{"Fn::GetAtt": ["AppFn", "Arn"]},
                                  {"Fn::Sub": "${AppFn.Arn}:*"}]},
                    {"Effect": "Allow", "Action": "lambda:InvokeFunction",
                     "Resource": [{"Fn::GetAtt": ["HookFn", "Arn"]},
                                  {"Fn::Sub": "${HookFn.Arn}:*"}]}]}}]}},
        "App": {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": n["app"], "ComputePlatform": "Lambda"}},
        "Dg": {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
            "ApplicationName": {"Ref": "App"}, "DeploymentGroupName": n["group"],
            "ServiceRoleArn": {"Fn::GetAtt": ["CdRole", "Arn"]},
            "DeploymentConfigName": "CodeDeployDefault.LambdaAllAtOnce",
            "DeploymentStyle": {"DeploymentType": "BLUE_GREEN",
                                "DeploymentOption": "WITH_TRAFFIC_CONTROL"}}},
        "Current": {"Type": "AWS::Lambda::Alias",
                    "Properties": {"FunctionName": {"Ref": "AppFn"}, "Name": "current",
                                   "FunctionVersion": {
                                       "Fn::GetAtt": [f"Release{points_to}", "Version"]}},
                    "UpdatePolicy": {"CodeDeployLambdaAliasUpdate": {
                        "ApplicationName": {"Ref": "App"},
                        "DeploymentGroupName": {"Ref": "Dg"},
                        "BeforeAllowTrafficHook": {"Ref": "HookFn"}}}},
    }
    for i in range(1, versions + 1):
        resources[f"Release{i}"] = {"Type": "AWS::Lambda::Version",
                                    "Properties": {"FunctionName": {"Ref": "AppFn"}}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _deployments(cd, n):
    """Deployment ids of the group, each checked against the d-XXXXXXXXX form."""
    pages = cd.get_paginator("list_deployments").paginate(
        applicationName=n["app"], deploymentGroupName=n["group"])
    ids = {d for page in pages for d in page["deployments"]}
    for deployment_id in ids:
        assert re.fullmatch(r"d-[A-Z0-9]{9}", deployment_id), (
            f"deployment id {deployment_id!r} is not of the form d-XXXXXXXXX"
        )
    return ids


def _hook_outcome(cd, deployment_id):
    """(status, error code, BeforeAllowTraffic, AllowTraffic) of a one-target Lambda deployment."""
    info = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]
    ids = cd.list_deployment_targets(deploymentId=deployment_id)["targetIds"]
    assert len(ids) == 1, f"deployment has {len(ids)} targets, expected one"
    target = cd.batch_get_deployment_targets(
        deploymentId=deployment_id, targetIds=ids)["deploymentTargets"][0]["lambdaTarget"]
    events = {e["lifecycleEventName"]: e["status"] for e in target["lifecycleEvents"]}
    return (info["status"], info.get("errorInformation", {}).get("code"),
            events.get("BeforeAllowTraffic"), events.get("AllowTraffic"))


def _served(lam, fn, qualifier):
    resp = lam.invoke(FunctionName=fn, Qualifier=qualifier, Payload=b"{}")
    assert "FunctionError" not in resp, f"{qualifier!r} raised: {resp['Payload'].read()!r}"
    return resp["ExecutedVersion"], json.loads(resp["Payload"].read())


@tags("axis:rejection", "cap:c7", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A BeforeAllowTraffic hook reporting Failed fails the CodeDeploy deployment and rolls the
    stack update back, leaving the alias on the version it served; a healthy release goes through.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/reference-appspec-file-structure-hooks.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-cfncd-hook-")
    n = {"fn": f"{stack}-fn", "hook": f"{stack}-pretest", "app": f"{stack}-app",
         "group": f"{stack}-dg"}

    made = {}
    ctx.on_cleanup(lambda: made and _drop_stack(cf, made["id"]))
    made["id"] = cf.create_stack(
        StackName=stack, TemplateBody=_stack_template(n, "r1", True, 1, 1),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    stack_id = made["id"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"stack/{re.escape(stack)}/[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
        stack_id), f"CreateStack returned a StackId not in the stack ARN form: {stack_id!r}"
    status = _await_stack(cf, stack_id, _deadline_cap(ctx, 600.0))
    assert status == "CREATE_COMPLETE", f"initial stack ended {status!r}"

    # Control: a release that answers healthy passes the hook and takes the alias.
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_template(n, "r2", True, 2, 2),
                    Capabilities=["CAPABILITY_IAM"])
    status = _await_stack(cf, stack_id, _deadline_cap(ctx, 600.0))
    assert status == "UPDATE_COMPLETE", f"healthy release update ended {status!r}"
    first = _deployments(cd, n)
    assert len(first) == 1, f"healthy release ran {len(first)} deployment(s), expected one"
    outcome = _hook_outcome(cd, next(iter(first)))
    assert outcome == ("Succeeded", None, "Succeeded", "Succeeded"), (
        f"healthy release deployment reads {outcome!r}"
    )
    served = _served(lam, n["fn"], "current")
    assert served == ("2", {"v": "2", "rel": "r2", "healthy": True}), (
        f"invoking current served {served!r}"
    )

    # The one change: the next release answers unhealthy, so the hook reports Failed.
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_template(n, "r3", False, 3, 3),
                    Capabilities=["CAPABILITY_IAM"])
    status = _await_stack(cf, stack_id, _deadline_cap(ctx, 900.0))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"unhealthy release update ended {status!r}"
    later = _deployments(cd, n) - first
    outcomes = [_hook_outcome(cd, d) for d in later]
    assert outcomes == [("Failed", "HOOK_EXECUTION_FAILURE", "Failed", "Skipped")], (
        f"the unhealthy release's deployments read {outcomes!r}"
    )

    alias = lam.get_alias(FunctionName=n["fn"], Name="current")
    assert (alias["FunctionVersion"], "RoutingConfig" in alias) == ("2", False), (
        f"after the rejected release the alias reads {alias!r}: expected version 2 only"
    )
    served = _served(lam, n["fn"], "current")
    assert served == ("2", {"v": "2", "rel": "r2", "healthy": True}), (
        f"invoking current served {served!r}"
    )
    versions = [v["Version"] for page in lam.get_paginator("list_versions_by_function").paginate(
        FunctionName=n["fn"]) for v in page["Versions"]]
    assert sorted(versions) == ["$LATEST", "1", "2"], (
        f"after the rollback the function lists versions {sorted(versions)!r}"
    )
    served = _served(lam, n["fn"], "$LATEST")
    assert served == ("$LATEST", {"v": "$LATEST", "rel": "r2", "healthy": True}), (
        f"invoking $LATEST served {served!r}"
    )

    _drop_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
