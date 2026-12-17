"""deploy-lambda-alias-codedeploy-canary-update-shifts-ten-percent-then-completes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-alias-codedeploy-canary-update-shifts-ten-percent-then-completes"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy", "lambda"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_STACK_ID = re.compile(
    r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/[A-Za-z0-9-]+/[0-9a-f-]{36}$"
)
_DEPLOYMENT_ID = re.compile(r"^d-[A-Z0-9]{9}$")
_CANARY = "CodeDeployDefault.LambdaCanary10Percent5Minutes"


def _budget_s(ctx, floor_s):
    """Seconds a wait may take: what the check has left less a margin, never below ``floor_s``."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 30.0)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def stack_status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def wait_stack(cf, stack_id, terminal, timeout_s):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = stack_status(cf, stack_id)
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(ctx, cf, stack_id):
    """Delete by StackId and raise unless it reaches DELETE_COMPLETE; a second call is a no-op."""
    status = stack_status(cf, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        wait_stack(cf, stack_id, _TERMINAL, _budget_s(ctx, 120.0))
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, _budget_s(ctx, 120.0))
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def create_stack(ctx, cf, name, template):
    """CreateStack with CAPABILITY_IAM, tagged sim2real=<name>; its delete is registered first."""
    created = {}

    def undo():
        stack_id = created.get("StackId")
        if stack_id is not None:
            delete_stack(ctx, cf, stack_id)

    ctx.on_cleanup(undo)
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    assert _STACK_ID.match(created["StackId"]), f"StackId shape: {created['StackId']!r}"
    return created["StackId"]


def failures(cf, stack_id):
    """``(logical id, status, reason)`` of every *_FAILED event, for a failure message."""
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)
            if e["ResourceStatus"].endswith("_FAILED")]


def resource_id(cf, stack_id, logical_id):
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=logical_id
    )["StackResourceDetail"]["PhysicalResourceId"]


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; return the settled result."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the error ``fn()`` is refused with; a success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _template(names, release):
    """A function, one published Version per ``release``, an alias shifted by CodeDeploy."""
    version_id = f"Version{release}"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FunctionRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Tags": [{"Key": "sim2real", "Value": names["stack"]}],
            }},
            "Function": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": names["function"],
                "Runtime": "python3.12",
                "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["FunctionRole", "Arn"]},
                "Code": {"ZipFile": "import os\n\ndef handler(event, context):\n"
                                    "    return os.environ['RELEASE']\n"},
                "Environment": {"Variables": {"RELEASE": release}},
            }},
            version_id: {"Type": "AWS::Lambda::Version", "Properties": {
                "FunctionName": {"Ref": "Function"},
                "Description": f"release {release}",
            }},
            "DeployRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "shift-alias", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [
                        {"Effect": "Allow",
                         "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                                    "lambda:GetProvisionedConcurrencyConfig"],
                         "Resource": [{"Fn::GetAtt": ["Function", "Arn"]},
                                      {"Fn::Sub": "${Function.Arn}:*"}]},
                        {"Effect": "Allow", "Action": "cloudwatch:DescribeAlarms",
                         "Resource": "*"},
                    ]}}],
                "Tags": [{"Key": "sim2real", "Value": names["stack"]}],
            }},
            "Application": {"Type": "AWS::CodeDeploy::Application", "Properties": {
                "ApplicationName": names["application"],
                "ComputePlatform": "Lambda",
            }},
            "DeploymentGroup": {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
                "ApplicationName": {"Ref": "Application"},
                "DeploymentGroupName": names["group"],
                "ServiceRoleArn": {"Fn::GetAtt": ["DeployRole", "Arn"]},
                "DeploymentConfigName": _CANARY,
                "DeploymentStyle": {"DeploymentType": "BLUE_GREEN",
                                    "DeploymentOption": "WITH_TRAFFIC_CONTROL"},
            }},
            "Alias": {
                "Type": "AWS::Lambda::Alias",
                "Properties": {
                    "FunctionName": {"Ref": "Function"},
                    "FunctionVersion": {"Fn::GetAtt": [version_id, "Version"]},
                    "Name": "live",
                },
                "UpdatePolicy": {"CodeDeployLambdaAliasUpdate": {
                    "ApplicationName": {"Ref": "Application"},
                    "DeploymentGroupName": {"Ref": "DeploymentGroup"},
                }},
            },
        },
    })


def _deployments(cd, names):
    return paginate(cd, "list_deployments", "deployments",
                    applicationName=names["application"],
                    deploymentGroupName=names["group"])


def _alias(lam, names):
    got = lam.get_alias(FunctionName=names["function"], Name="live")
    return got["FunctionVersion"], got.get("RoutingConfig", {}).get("AdditionalVersionWeights", {})


# timing:real-time — workflow: 300 s https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-configurations.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control",
      "timing:real-time")
def run(ctx) -> None:
    """A stack update publishing a Version shifts the alias by one CodeDeploy canary deployment.

    During the bake the alias keeps the old version with the new at 0.1; then it moves whole.
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-cdcanary-")
    names = {"stack": stack, "function": ctx.unique_name("sim2real-cdcanary-fn-"),
             "application": ctx.unique_name("sim2real-cdcanary-app-"),
             "group": ctx.unique_name("sim2real-cdcanary-dg-")}

    stack_id = create_stack(ctx, cf, stack, _template(names, "1"))
    status = wait_stack(cf, stack_id, _TERMINAL, _budget_s(ctx, 300.0))
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {failures(cf, stack_id)!r}"
    assert resource_id(cf, stack_id, "Application") == names["application"]
    group = cd.get_deployment_group(applicationName=names["application"],
                                    deploymentGroupName=names["group"])["deploymentGroupInfo"]
    seen = (group["computePlatform"], group["deploymentConfigName"],
            group["deploymentStyle"])
    assert seen == ("Lambda", _CANARY, {"deploymentType": "BLUE_GREEN",
                                        "deploymentOption": "WITH_TRAFFIC_CONTROL"}), (
        f"deployment group reads {seen!r}")
    assert _alias(lam, names) == ("1", {}), f"alias after create reads {_alias(lam, names)!r}"
    assert _deployments(cd, names) == [], "a deployment exists before any update"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, "2"),
                    Capabilities=["CAPABILITY_IAM"])

    # The canary step: CodeDeploy routes 10% to the new version and holds it for the bake.
    shifted = until(lambda: _alias(lam, names), lambda a: a[1] != {},
                    timeout_s=_budget_s(ctx, 300.0))
    assert shifted == ("1", {"2": 0.1}), f"alias during the bake reads {shifted!r}"
    deployments = _deployments(cd, names)
    assert len(deployments) == 1 and _DEPLOYMENT_ID.match(deployments[0]), (
        f"deployments for the group during the bake: {deployments!r}")
    status = stack_status(cf, stack_id)
    assert status == "UPDATE_IN_PROGRESS", f"stack reads {status!r} while the canary bakes"

    status = wait_stack(cf, stack_id, _TERMINAL, _budget_s(ctx, 600.0))
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}: {failures(cf, stack_id)!r}"
    assert _alias(lam, names) == ("2", {}), f"alias after the update reads {_alias(lam, names)!r}"
    info = cd.get_deployment(deploymentId=deployments[0])["deploymentInfo"]
    got = {k: info[k] for k in ("status", "applicationName", "deploymentGroupName",
                                "deploymentConfigName")}
    want = {"status": "Succeeded", "applicationName": names["application"],
            "deploymentGroupName": names["group"], "deploymentConfigName": _CANARY}
    assert got == want, f"deployment reads {got!r}, expected {want!r}"
    assert _deployments(cd, names) == deployments, "the update ran more than one deployment"
    versions = sorted(v["Version"] for v in paginate(
        lam, "list_versions_by_function", "Versions", FunctionName=names["function"]))
    assert versions == ["$LATEST", "2"], f"versions after the replaced Version: {versions!r}"

    delete_stack(ctx, cf, stack_id)
    code, message = _refusal(lambda: lam.get_function(FunctionName=names["function"]))
    assert code == "ResourceNotFoundException", f"GetFunction after the delete: {code!r}"
    head, tail = "Function not found: arn:", f":function:{names['function']}"
    assert message.startswith(head) and message.endswith(tail), (
        f"GetFunction refusal {message!r}, expected {head!r} + <partition:region:account> + "
        f"{tail!r}")
    assert re.fullmatch(r"aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}",
                        message[len(head):len(message) - len(tail)]), f"refusal {message!r}"
    app = names["application"]
    code, message = _refusal(lambda: cd.get_application(applicationName=app))
    assert code == "ApplicationDoesNotExistException", f"GetApplication after the delete: {code!r}"
    head = "No application found for name: "
    assert message.startswith(head) and message.endswith(app), (
        f"GetApplication refusal {message!r}, expected {head!r} + the application name")
    assert message[len(head):] == app, f"refusal names {message[len(head):]!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
