"""deploy-cfn-alias-version-change-runs-codedeploy-deployment."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-alias-version-change-runs-codedeploy-deployment"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy", "lambda"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0

_CODE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'version': os.environ['AWS_LAMBDA_FUNCTION_VERSION'], 'release': '%s'}\n"
)


def _budget(cap_s, ctx):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 120.0))


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll the stack by StackId, backing off from 2 s to 10 s, until a status in ``terminal``."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def _template(names, release, versions, alias_target, description):
    """Function, numbered versions, an alias under a CodeDeploy update policy, app and group."""
    resources = {
        "FnRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole"}]}}},
        "Fn": {"Type": "AWS::Lambda::Function", "Properties": {
            "FunctionName": names["fn"], "Runtime": "python3.12", "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["FnRole", "Arn"]}, "MemorySize": 128, "Timeout": 10,
            "Code": {"ZipFile": _CODE % release}}},
        "DeployRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "shift-alias", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                               "lambda:GetProvisionedConcurrencyConfig"],
                    "Resource": [{"Fn::GetAtt": ["Fn", "Arn"]},
                                 {"Fn::Sub": "${Fn.Arn}:*"}]}]}}]}},
        "App": {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": names["app"], "ComputePlatform": "Lambda"}},
        "Group": {"Type": "AWS::CodeDeploy::DeploymentGroup", "Properties": {
            "ApplicationName": {"Ref": "App"}, "DeploymentGroupName": names["group"],
            "ServiceRoleArn": {"Fn::GetAtt": ["DeployRole", "Arn"]},
            "DeploymentConfigName": "CodeDeployDefault.LambdaAllAtOnce",
            "DeploymentStyle": {"DeploymentType": "BLUE_GREEN",
                                "DeploymentOption": "WITH_TRAFFIC_CONTROL"}}},
        "Alias": {"Type": "AWS::Lambda::Alias",
                  "Properties": {
                      "FunctionName": {"Ref": "Fn"}, "Name": "live",
                      "Description": description,
                      "FunctionVersion": {"Fn::GetAtt": [f"V{alias_target}", "Version"]}},
                  "UpdatePolicy": {"CodeDeployLambdaAliasUpdate": {
                      "ApplicationName": {"Ref": "App"},
                      "DeploymentGroupName": {"Ref": "Group"}}}},
    }
    for n in range(1, versions + 1):
        resources[f"V{n}"] = {"Type": "AWS::Lambda::Version",
                              "Properties": {"FunctionName": {"Ref": "Fn"},
                                             "Description": f"release r{n}"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _refusal(fn):
    """``(code, message)`` of the error ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _group_deployments(cd, app, group):
    """Deployment ids of one group, each checked against the d-XXXXXXXXX form."""
    pages = cd.get_paginator("list_deployments").paginate(
        applicationName=app, deploymentGroupName=group)
    ids = [d for page in pages for d in page["deployments"]]
    for deployment_id in ids:
        assert re.fullmatch(r"d-[A-Z0-9]{9}", deployment_id), (
            f"deployment id {deployment_id!r} is not of the form d-XXXXXXXXX"
        )
    return ids


def _target(cd, deployment_id):
    """(type, function, alias, current version, target version) of a one-target deployment."""
    target_ids = cd.list_deployment_targets(deploymentId=deployment_id)["targetIds"]
    assert len(target_ids) == 1, f"deployment has {len(target_ids)} targets, expected one"
    target = cd.batch_get_deployment_targets(
        deploymentId=deployment_id, targetIds=target_ids)["deploymentTargets"][0]
    info = target["lambdaTarget"]["lambdaFunctionInfo"]
    return (target["deploymentTargetType"], info["functionName"], info["functionAlias"],
            info["currentVersion"], info["targetVersion"])


def _invoke(lam, fn, qualifier):
    resp = lam.invoke(FunctionName=fn, Qualifier=qualifier, Payload=b"{}")
    assert "FunctionError" not in resp, f"invoking {qualifier!r} failed: {resp['Payload'].read()!r}"
    return resp["ExecutedVersion"], json.loads(resp["Payload"].read())


@tags("axis:happy-path", "cap:c7", "concern:deploy", "concern:data-plane", "plane:control",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A stack update moving a CodeDeploy-managed alias to a new version runs one deployment from
    the old version to the new one, after which the alias serves the new code; an update that
    keeps the version runs a same-version deployment.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-cfncd-alias-")
    names = {"fn": f"{stack}-fn", "app": f"{stack}-app", "group": f"{stack}-dg"}

    created = {}

    def _cleanup_stack():
        if "id" in created:
            delete_stack(cf, created["id"])

    ctx.on_cleanup(_cleanup_stack)
    created["id"] = cf.create_stack(
        StackName=stack, TemplateBody=_template(names, "r1", 1, 1, "first"),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    stack_id = created["id"]
    shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
        rf"stack/{re.escape(stack)}/[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
        stack_id)
    assert shape, f"CreateStack returned a StackId not in the stack ARN form: {stack_id!r}"
    partition = shape.group(1)
    status = wait_stack(cf, stack_id, timeout_s=_budget(600.0, ctx))
    assert status == "CREATE_COMPLETE", f"initial stack ended {status!r}"
    assert _group_deployments(cd, names["app"], names["group"]) == [], (
        "creating the alias already started a deployment"
    )
    served = _invoke(lam, names["fn"], "live")
    assert served == ("1", {"version": "1", "release": "r1"}), (
        f"invoking live served {served!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, "r2", 2, 2, "first"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_budget(900.0, ctx))
    assert status == "UPDATE_COMPLETE", f"version-moving update ended {status!r}"

    deployments = _group_deployments(cd, names["app"], names["group"])
    assert len(deployments) == 1, f"the update ran {len(deployments)} deployment(s): expected one"
    info = cd.get_deployment(deploymentId=deployments[0])["deploymentInfo"]
    got = (info["status"], info["creator"], info["applicationName"],
           info["deploymentGroupName"], info["deploymentConfigName"], info["computePlatform"])
    want = ("Succeeded", "user", names["app"], names["group"],
            "CodeDeployDefault.LambdaAllAtOnce", "Lambda")
    assert got == want, f"deployment reads {got!r}, expected {want!r}"

    got = _target(cd, deployments[0])
    want = ("LambdaTarget", names["fn"], "live", "1", "2")
    assert got == want, f"deployment target reads {got!r}, expected {want!r}"

    alias = lam.get_alias(FunctionName=names["fn"], Name="live")
    assert (alias["FunctionVersion"], "RoutingConfig" in alias) == ("2", False), (
        f"alias after the update reads {alias!r}: expected version 2 with no traffic split"
    )
    served = _invoke(lam, names["fn"], "live")
    assert served == ("2", {"version": "2", "release": "r2"}), (
        f"invoking live served {served!r}"
    )
    served = _invoke(lam, names["fn"], "1")
    assert served == ("1", {"version": "1", "release": "r1"}), (
        f"invoking 1 served {served!r}"
    )

    # An alias change that keeps the version still goes through the deployment group.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, "r2", 2, 2, "second"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_budget(600.0, ctx))
    assert status == "UPDATE_COMPLETE", f"description-only update ended {status!r}"
    after = lam.get_alias(FunctionName=names["fn"], Name="live")
    assert (after["FunctionVersion"], after["Description"]) == ("2", "second"), (
        f"alias after the description-only update reads {after!r}"
    )
    fresh = sorted(set(_group_deployments(cd, names["app"], names["group"])) - set(deployments))
    assert len(fresh) == 1, f"the description-only update ran {len(fresh)} new deployment(s)"
    status = cd.get_deployment(deploymentId=fresh[0])["deploymentInfo"]["status"]
    assert status == "Succeeded", f"the description-only deployment ended {status!r}"
    got = _target(cd, fresh[0])
    want = ("LambdaTarget", names["fn"], "live", "2", "2")
    assert got == want, f"description-only deployment target reads {got!r}, expected {want!r}"
    served = _invoke(lam, names["fn"], "live")
    assert served == ("2", {"version": "2", "release": "r2"}), (
        f"invoking live served {served!r}"
    )

    delete_stack(cf, stack_id)
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{names['fn']}"
    got = _refusal(lambda: cd.get_application(applicationName=names["app"]))
    assert got == ("ApplicationDoesNotExistException",
                   f"No application found for name: {names['app']}"), (
        f"reading the deleted application gave {got!r}"
    )
    got = _refusal(lambda: lam.get_function(FunctionName=names["fn"]))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"reading the deleted function gave {got!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
