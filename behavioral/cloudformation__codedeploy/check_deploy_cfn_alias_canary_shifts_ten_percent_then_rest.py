"""deploy-cfn-alias-canary-shifts-ten-percent-then-rest."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-alias-canary-shifts-ten-percent-then-rest"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy", "lambda"]

_CANARY = "CodeDeployDefault.LambdaCanary10Percent5Minutes"
_CANARY_INTERVAL_S = 300
_HOLD_READS_S = (60, 120, 180, 240)
_STACK_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED",
})

_HANDLER = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'served_by': os.environ['AWS_LAMBDA_FUNCTION_VERSION'], 'build': '%s'}\n"
)


def _cap(ctx, wanted_s):
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 150.0))


def _stack_status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _settle(cf, stack_id, timeout_s, done=_STACK_DONE):
    """Poll the stack, backing off from 2 s to 10 s, until a status in ``done``."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        status = _stack_status(cf, stack_id)
        if status in done:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _remove_stack(cf, stack_id):
    """Wait out any update, delete, and raise unless the stack reaches DELETE_COMPLETE."""
    status = _stack_status(cf, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _settle(cf, stack_id, 600.0)
    cf.delete_stack(StackName=stack_id)
    status = _settle(cf, stack_id, 600.0, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _body(fn_name, app_name, group_name, build, version_count, live):
    """A function with ``version_count`` versions and a canary-shifted alias on version ``live``."""
    res = {
        "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole"}]}}},
        "Func": {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": fn_name, "Runtime": "python3.12", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]}, "MemorySize": 128, "Timeout": 10,
            "Code": {"ZipFile": _HANDLER % build}}},
        "ShiftRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "route-alias", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                               "lambda:GetProvisionedConcurrencyConfig"],
                    "Resource": [{"Fn::GetAtt": ["Func", "Arn"]},
                                 {"Fn::Sub": "${Func.Arn}:*"}]}]}}]}},
        "Application": {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": app_name, "ComputePlatform": "Lambda"}},
        "DeploymentGroup": {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
            "ApplicationName": {"Ref": "Application"}, "DeploymentGroupName": group_name,
            "ServiceRoleArn": {"Fn::GetAtt": ["ShiftRole", "Arn"]},
            "DeploymentConfigName": _CANARY,
            "DeploymentStyle": {"DeploymentType": "BLUE_GREEN",
                                "DeploymentOption": "WITH_TRAFFIC_CONTROL"}}},
        "Prod": {"Type": "AWS::Lambda::Alias",
                 "Properties": {"FunctionName": {"Ref": "Func"}, "Name": "prod",
                                "FunctionVersion": {"Fn::GetAtt": [f"Ver{live}", "Version"]}},
                 "UpdatePolicy": {"CodeDeployLambdaAliasUpdate": {
                     "ApplicationName": {"Ref": "Application"},
                     "DeploymentGroupName": {"Ref": "DeploymentGroup"}}}},
    }
    for n in range(1, version_count + 1):
        res[f"Ver{n}"] = {"Type": "AWS::Lambda::Version",
                          "Properties": {"FunctionName": {"Ref": "Func"}}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res})


def _only_deployment(cd, app_name, group_name):
    ids = [d for page in cd.get_paginator("list_deployments").paginate(
        applicationName=app_name, deploymentGroupName=group_name) for d in page["deployments"]]
    assert len(ids) == 1, f"the group holds {len(ids)} deployment(s), expected one"
    assert re.fullmatch(r"d-[A-Z0-9]{9}", ids[0]), (
        f"deployment id {ids[0]!r} is not of the form d-XXXXXXXXX"
    )
    return ids[0]


def _split_or_done(lam, cf, fn_name, stack_id, timeout_s):
    """Poll GetAlias, backing off from 2 s to 10 s, until it carries a split or the update ends."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        alias = lam.get_alias(FunctionName=fn_name, Name="prod")
        if alias.get("RoutingConfig", {}).get("AdditionalVersionWeights"):
            return alias
        if _stack_status(cf, stack_id) in _STACK_DONE:
            return alias
        if time.monotonic() > deadline:
            raise AssertionError(f"alias shows no traffic split after {timeout_s:.0f}s: {alias!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


# timing:real-time — schedule: 300 s
@tags("axis:happy-path", "cap:c7", "concern:deploy", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """Under LambdaCanary10Percent5Minutes a stack update first routes 10% of the alias to the new
    version while 90% stays on the old one, and only after the 5-minute interval moves the rest.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-configurations.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-cfncd-canary-")
    fn_name, app_name, group_name = f"{stack}-fn", f"{stack}-app", f"{stack}-dg"

    holder = {}
    ctx.on_cleanup(lambda: holder and _remove_stack(cf, holder["id"]))
    holder["id"] = cf.create_stack(
        StackName=stack, TemplateBody=_body(fn_name, app_name, group_name, "b1", 1, 1),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    stack_id = holder["id"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"stack/{re.escape(stack)}/[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
        stack_id), f"CreateStack returned a StackId not in the stack ARN form: {stack_id!r}"
    status = _settle(cf, stack_id, _cap(ctx, 600.0))
    assert status == "CREATE_COMPLETE", f"initial stack ended {status!r}"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_body(fn_name, app_name, group_name, "b2", 2, 2),
                    Capabilities=["CAPABILITY_IAM"])
    split = _split_or_done(lam, cf, fn_name, stack_id, _cap(ctx, 240.0))
    seen = time.monotonic()
    got = (split["FunctionVersion"], split.get("RoutingConfig"))
    want = ("1", {"AdditionalVersionWeights": {"2": 0.1}})
    assert got == want, f"during the canary the alias reads {got!r}, expected {want!r}"
    deployment = _only_deployment(cd, app_name, group_name)
    info = cd.get_deployment(deploymentId=deployment)["deploymentInfo"]
    assert (info["deploymentConfigName"], info["status"]) == (_CANARY, "InProgress"), (
        f"while traffic is split the deployment reads {info['deploymentConfigName']!r} "
        f"{info['status']!r}"
    )

    # The split was in place when first read, so each of these reads falls inside the interval.
    for offset_s in _HOLD_READS_S:
        time.sleep(max(0.0, seen + offset_s - time.monotonic()))
        held = lam.get_alias(FunctionName=fn_name, Name="prod")
        got = (held["FunctionVersion"], held.get("RoutingConfig"))
        assert got == want, (
            f"{offset_s}s into the canary interval the alias reads {got!r}, expected {want!r}"
        )

    status = _settle(cf, stack_id, _cap(ctx, 900.0))
    assert status == "UPDATE_COMPLETE", f"canary update ended {status!r}"
    final = lam.get_alias(FunctionName=fn_name, Name="prod")
    assert (final["FunctionVersion"], "RoutingConfig" in final) == ("2", False), (
        f"after the canary the alias reads {final!r}: expected all traffic on version 2"
    )
    resp = lam.invoke(FunctionName=fn_name, Qualifier="prod", Payload=b"{}")
    served = (resp["ExecutedVersion"], json.loads(resp["Payload"].read()))
    assert served == ("2", {"served_by": "2", "build": "b2"}), f"alias served {served!r}"

    info = cd.get_deployment(deploymentId=deployment)["deploymentInfo"]
    assert info["status"] == "Succeeded", f"canary deployment ended {info['status']!r}"
    held_s = (info["completeTime"] - info["createTime"]).total_seconds()
    # elapsed-bound: the canary interval is a documented lower bound on when the rest shifts.
    assert held_s >= _CANARY_INTERVAL_S, (
        f"the deployment finished {held_s:.0f}s after it started, before the "
        f"{_CANARY_INTERVAL_S}s canary interval"
    )

    _remove_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
