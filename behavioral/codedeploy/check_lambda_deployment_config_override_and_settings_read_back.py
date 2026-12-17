"""lambda-deployment-config-override-and-settings-read-back."""
from __future__ import annotations

import hashlib
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-deployment-config-override-and-settings-read-back"
GROUP = "lambda-deployment"
SERVICES = ["codedeploy"]

_DEPLOYMENT_ID = r"d-[A-Z0-9]{9}"
_DONE = ("Succeeded", "Failed", "Stopped")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, service, statements):
    """A role ``service`` may assume, with ``statements`` as its one inline policy."""
    name = ctx.unique_name("sim2real-behav-cdlam-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="deploy-access", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="deploy-access"),
            "NoSuchEntity"))
    return arn


def _zip(text):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", f"def handler(event, context):\n    return {text!r}\n")
    return buf.getvalue()


def _function_with_two_versions(ctx, lam, role_arn, fn):
    """A function with published versions 1 and 2 and alias ``live`` on version 1."""
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.12", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _zip("one")},
                                Tags={"sim2real": fn})
            break
        except ClientError as exc:
            # A new execution role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    first = lam.publish_version(FunctionName=fn)["Version"]
    lam.update_function_code(FunctionName=fn, ZipFile=_zip("two"))
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    second = lam.publish_version(FunctionName=fn)["Version"]
    assert (first, second) == ("1", "2"), f"published versions {(first, second)!r}"
    lam.create_alias(FunctionName=fn, Name="live", FunctionVersion="1")
    return first, second


def _group(cd, app, dg, role_arn, config):
    """A blue/green Lambda deployment group, retried while CodeDeploy cannot yet assume the role."""
    for attempt in range(10):
        try:
            return cd.create_deployment_group(
                applicationName=app, deploymentGroupName=dg, serviceRoleArn=role_arn,
                deploymentConfigName=config,
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"},
                tags=[{"Key": "sim2real", "Value": dg}])["deploymentGroupId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _settle(cd, dep_id, budget_s):
    """Poll GetDeployment until the deployment is terminal; return its deploymentInfo."""
    deadline = time.monotonic() + budget_s
    while True:
        info = cd.get_deployment(deploymentId=dep_id)["deploymentInfo"]
        if info["status"] in _DONE:
            return info
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment still {info['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _stop_if_running(cd, dep_id):
    """Stop the deployment unless it is already terminal, then wait until it is."""
    if cd.get_deployment(deploymentId=dep_id)["deploymentInfo"]["status"] not in _DONE:
        try:
            cd.stop_deployment(deploymentId=dep_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
                raise
    _settle(cd, dep_id, 300.0)


def _appspec(fn, current, target):
    return json.dumps({"version": 0.0, "Resources": [{"target": {
        "Type": "AWS::Lambda::Function",
        "Properties": {"Name": fn, "Alias": "live", "CurrentVersion": current,
                       "TargetVersion": target}}}]})


def _setup(ctx):
    """Roles, a two-version function, an application and a canary deployment group."""
    iam, lam, cd = ctx.client("iam"), ctx.client("lambda"), ctx.client("codedeploy")
    fn = ctx.unique_name("sim2real-behav-cdlam-fn-")
    app = ctx.unique_name("sim2real-behav-cdlam-app-")
    dg = ctx.unique_name("sim2real-behav-cdlam-dg-")
    fn_arn = f"arn:*:lambda:{ctx.region}:{ctx.account}:function:{fn}*"
    deploy_role = _role(ctx, iam, "codedeploy.amazonaws.com", [
        {"Effect": "Allow", "Resource": fn_arn,
         "Action": ["lambda:GetAlias", "lambda:UpdateAlias", "lambda:GetFunction",
                    "lambda:GetFunctionConfiguration", "lambda:InvokeFunction",
                    "lambda:GetProvisionedConcurrencyConfig"]},
        {"Effect": "Allow", "Resource": "*", "Action": ["cloudwatch:DescribeAlarms"]},
    ])
    exec_role = _role(ctx, iam, "lambda.amazonaws.com", [])
    versions = _function_with_two_versions(ctx, lam, exec_role, fn)
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": app}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    _group(cd, app, dg, deploy_role, "CodeDeployDefault.LambdaCanary10Percent5Minutes")
    return cd, lam, fn, app, dg, versions


def _budget(ctx):
    left = ctx.time_left()
    return 600.0 if left is None else max(30.0, min(600.0, left - 120.0))


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment's own config overrides its group's, and GetDeployment reads back what was set.

    The all-at-once override shifts the alias wholly to the target; the group keeps its canary.
    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_CreateDeployment.html
    """
    cd, lam, fn, app, dg, (first, second) = _setup(ctx)
    spec = _appspec(fn, first, second)
    rollback = {"enabled": True, "events": ["DEPLOYMENT_FAILURE"]}
    note = f"shift {fn} live to version {second}"

    dep_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=dg,
        deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce", description=note,
        autoRollbackConfiguration=rollback,
        revision={"revisionType": "AppSpecContent", "appSpecContent": {"content": spec}},
    )["deploymentId"]
    assert re.fullmatch(_DEPLOYMENT_ID, dep_id), f"deployment id {dep_id!r} has the wrong form"
    ctx.on_cleanup(lambda: _stop_if_running(cd, dep_id))

    info = _settle(cd, dep_id, _budget(ctx))
    assert info["status"] == "Succeeded", (
        f"deployment ended {info['status']!r}: {info.get('errorInformation')!r}"
    )
    got = {k: info.get(k) for k in ("applicationName", "deploymentGroupName",
                                    "deploymentConfigName", "description", "computePlatform",
                                    "creator", "autoRollbackConfiguration")}
    want = {"applicationName": app, "deploymentGroupName": dg,
            "deploymentConfigName": "CodeDeployDefault.LambdaAllAtOnce", "description": note,
            "computePlatform": "Lambda", "creator": "user", "autoRollbackConfiguration": rollback}
    assert got == want, f"GetDeployment read back {got!r}, expected {want!r}"
    style = info.get("deploymentStyle")
    assert style == {"deploymentType": "BLUE_GREEN", "deploymentOption": "WITH_TRAFFIC_CONTROL"}, (
        f"the deployment did not carry its group's style: {style!r}"
    )
    revision = info["revision"]
    assert revision["revisionType"] == "AppSpecContent", f"revision {revision!r}"
    digest = hashlib.sha256(spec.encode()).hexdigest()
    stored = revision["appSpecContent"]
    assert stored.get("sha256") == digest, (
        f"revision appSpecContent {stored!r} does not carry the sha256 of the AppSpec sent"
    )

    listed = cd.list_deployments(applicationName=app, deploymentGroupName=dg)["deployments"]
    assert listed == [dep_id], f"the group lists {len(listed)} deployment(s), expected this one"
    group = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)
    kept = group["deploymentGroupInfo"]["deploymentConfigName"]
    assert kept == "CodeDeployDefault.LambdaCanary10Percent5Minutes", (
        f"the per-deployment override changed the group's config to {kept!r}"
    )
    alias = lam.get_alias(FunctionName=fn, Name="live")
    shifted = (alias["FunctionVersion"], alias.get("RoutingConfig", {}).get("AdditionalVersionWeights"))
    assert shifted[0] == second and not shifted[1], (
        f"alias after the all-at-once deployment: version, extra weights {shifted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
