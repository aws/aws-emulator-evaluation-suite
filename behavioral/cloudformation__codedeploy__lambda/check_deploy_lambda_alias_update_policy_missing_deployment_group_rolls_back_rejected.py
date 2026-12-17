"""deploy-lambda-alias-update-policy-missing-deployment-group-rolls-back-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-alias-update-policy-missing-deployment-group-rolls-back-rejected"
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
_ALL_AT_ONCE = "CodeDeployDefault.LambdaAllAtOnce"
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def _budget_s(ctx, floor_s):
    """Seconds a wait may take: what the check has left less a margin, never below ``floor_s``."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 30.0)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal, timeout_s):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(ctx, cf, stack_id):
    """Delete by StackId and raise unless it reaches DELETE_COMPLETE; a second call is a no-op."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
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


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def _refusal(fn):
    """``(code, message)`` of the error ``fn()`` is refused with; a success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _trust(principal):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": principal}}]}


def _stack_template(names, release, policy_group):
    """Function, Version, CodeDeploy app and group; the alias policy names ``policy_group``."""
    version_key = f"Release{release}"
    tag = [{"Key": "sim2real", "Value": names["stack"]}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "RunRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": _trust("lambda.amazonaws.com"),
                "Tags": tag,
            }},
            "Handler": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": names["function"],
                "Runtime": "python3.12",
                "Handler": "index.main",
                "Role": {"Fn::GetAtt": ["RunRole", "Arn"]},
                "Code": {"ZipFile": "def main(event, context):\n    return 'ok'\n"},
                "Environment": {"Variables": {"BUILD": release}},
            }},
            version_key: {"Type": "AWS::Lambda::Version", "Properties": {
                "FunctionName": {"Ref": "Handler"},
            }},
            "ShiftRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": _trust("codedeploy.amazonaws.com"),
                "Policies": [{"PolicyName": "alias-traffic", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [
                        {"Effect": "Allow",
                         "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                                    "lambda:GetProvisionedConcurrencyConfig"],
                         "Resource": [{"Fn::GetAtt": ["Handler", "Arn"]},
                                      {"Fn::Sub": "${Handler.Arn}:*"}]},
                        {"Effect": "Allow", "Action": "cloudwatch:DescribeAlarms",
                         "Resource": "*"},
                    ]}}],
                "Tags": tag,
            }},
            "App": {"Type": "AWS::CodeDeploy::Application", "Properties": {
                "ApplicationName": names["application"], "ComputePlatform": "Lambda",
            }},
            "Group": {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
                "ApplicationName": {"Ref": "App"},
                "DeploymentGroupName": names["group"],
                "ServiceRoleArn": {"Fn::GetAtt": ["ShiftRole", "Arn"]},
                "DeploymentConfigName": _ALL_AT_ONCE,
                "DeploymentStyle": {"DeploymentType": "BLUE_GREEN",
                                    "DeploymentOption": "WITH_TRAFFIC_CONTROL"},
            }},
            "Live": {
                "Type": "AWS::Lambda::Alias",
                "DependsOn": "Group",
                "Properties": {
                    "FunctionName": {"Ref": "Handler"},
                    "FunctionVersion": {"Fn::GetAtt": [version_key, "Version"]},
                    "Name": "live",
                },
                "UpdatePolicy": {"CodeDeployLambdaAliasUpdate": {
                    "ApplicationName": {"Ref": "App"},
                    "DeploymentGroupName": policy_group,
                }},
            },
        },
    })


def _names(ctx, label):
    return {"stack": ctx.unique_name(f"sim2real-cdpol-{label}-"),
            "function": ctx.unique_name(f"sim2real-cdpol-{label}-fn-"),
            "application": ctx.unique_name(f"sim2real-cdpol-{label}-app-"),
            "group": ctx.unique_name(f"sim2real-cdpol-{label}-dg-")}


def _alias_view(lam, names):
    got = lam.get_alias(FunctionName=names["function"], Name="live")
    return got["FunctionVersion"], got.get("RoutingConfig", {}).get("AdditionalVersionWeights", {})


def _group_deployments(cd, names):
    return paginate(cd, "list_deployments", "deployments",
                    applicationName=names["application"], deploymentGroupName=names["group"])


def _versions(lam, names):
    return sorted(v["Version"] for v in paginate(
        lam, "list_versions_by_function", "Versions", FunctionName=names["function"]))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An alias UpdatePolicy naming a missing deployment group fails the update, which rolls back.

    The twin naming its own group shifts the alias; the refused one keeps version 1, no deployment.
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    good = _names(ctx, "ok")
    bad = _names(ctx, "bad")
    missing = ctx.unique_name("sim2real-cdpol-absent-dg-")

    good_id = create_stack(ctx, cf, good["stack"],
                           _stack_template(good, "1", {"Ref": "Group"}))
    bad_id = create_stack(ctx, cf, bad["stack"], _stack_template(bad, "1", missing))
    for stack_id in (good_id, bad_id):
        status = wait_stack(cf, stack_id, _TERMINAL, _budget_s(ctx, 300.0))
        assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    assert _alias_view(lam, bad) == ("1", {}), f"alias after create {_alias_view(lam, bad)!r}"

    cf.update_stack(StackName=good_id, TemplateBody=_stack_template(good, "2", {"Ref": "Group"}),
                    Capabilities=["CAPABILITY_IAM"])
    cf.update_stack(StackName=bad_id, TemplateBody=_stack_template(bad, "2", missing),
                    Capabilities=["CAPABILITY_IAM"])

    # Control: the same update with the policy naming the stack's own group shifts the alias.
    status = wait_stack(cf, good_id, _TERMINAL, _budget_s(ctx, 400.0))
    assert status == "UPDATE_COMPLETE", f"control update ended {status!r}"
    assert _alias_view(lam, good) == ("2", {}), f"control alias {_alias_view(lam, good)!r}"
    shipped = _group_deployments(cd, good)
    assert len(shipped) == 1 and _DEPLOYMENT_ID.match(shipped[0]), f"control ran {shipped!r}"
    shipped_status = cd.get_deployment(deploymentId=shipped[0])["deploymentInfo"]["status"]
    assert shipped_status == "Succeeded", f"control deployment ended {shipped_status!r}"

    status = wait_stack(cf, bad_id, _TERMINAL, _budget_s(ctx, 400.0))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update naming a missing group ended {status!r}"
    reasons = [e.get("ResourceStatusReason") for e in stack_events(cf, bad_id)
               if e["LogicalResourceId"] == "Live" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(reasons) == 1, f"alias UPDATE_FAILED reasons: {reasons!r}"
    m = _HANDLER_REASON.match(reasons[0] or "")
    assert m is not None, f"not a resource-handler failure reason: {reasons[0]!r}"
    message = m["message"]
    assert m["code"] == "GeneralServiceException", f"alias handler code {m['code']!r}"
    head = f"No Deployment Group found for name: {missing} (Service: CodeDeploy, Status Code: "
    assert message.startswith(head) and message.endswith(")"), (
        f"alias UPDATE_FAILED reason {message!r}, expected {head!r} + <request id> + ')'")

    # Nothing shifted: the alias still serves version 1 alone, the new Version is rolled back.
    assert _alias_view(lam, bad) == ("1", {}), f"refused alias reads {_alias_view(lam, bad)!r}"
    assert _group_deployments(cd, bad) == [], "the stack's own group ran a deployment"
    assert _versions(lam, bad) == ["$LATEST", "1"], f"versions {_versions(lam, bad)!r}"
    # The same read on the stack's own group answered above (the control's one deployment, the
    # refused stack's none); on the name the policy gave, CodeDeploy knows no group.
    code, message = _refusal(lambda: cd.list_deployments(applicationName=bad["application"],
                                                         deploymentGroupName=missing))
    assert code == "DeploymentGroupDoesNotExistException", f"ListDeployments refused {code!r}"
    head = "No Deployment Group found for name: "
    assert message.startswith(head) and message.endswith(missing), (
        f"ListDeployments refusal {message!r}, expected {head!r} + the group name")
    assert message[len(head):] == missing, f"refusal names {message[len(head):]!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
