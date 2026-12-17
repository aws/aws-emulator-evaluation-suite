"""lambda-deployment-target-bare-function-name-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-deployment-target-bare-function-name-rejected"
GROUP = "lambda-deployments"
SERVICES = ["codedeploy"]

_ALIAS = "live"
_DONE = ("Succeeded", "Failed", "Stopped")
_DEPLOYMENT_ID = re.compile(r"d-[A-Z0-9]{9}")


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo`` and raises unless the resource is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bundle(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("handler.py", source)
    return buf.getvalue()


def _trust(service):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _role(ctx, iam, prefix, service):
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _retry_on(code, call):
    """Run ``call`` until IAM has propagated the role it names; at most ten attempts."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _status(cd, deployment_id, budget_s):
    """deploymentInfo once the deployment reaches a terminal status within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        info = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]
        if info["status"] in _DONE:
            return info
        assert time.monotonic() < deadline, (
            f"deployment still {info['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _settle(cd, deployment_id):
    """Stop a deployment a failed step left running, then wait for it to end."""
    if cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"] in _DONE:
        return
    cd.stop_deployment(deploymentId=deployment_id)
    _status(cd, deployment_id, 120)


def _spec(fn, current, target):
    return {"revisionType": "AppSpecContent", "appSpecContent": {"content": json.dumps({
        "version": 0.0, "Resources": [{"shift": {"Type": "AWS::Lambda::Function", "Properties": {
            "Name": fn, "Alias": _ALIAS, "CurrentVersion": current, "TargetVersion": target}}}]})}}


def _deploy(ctx, cd, app, group, revision):
    deployment_id = cd.create_deployment(applicationName=app, deploymentGroupName=group,
                                         revision=revision)["deploymentId"]
    assert _DEPLOYMENT_ID.fullmatch(deployment_id), f"deploymentId shape: {deployment_id!r}"
    ctx.on_cleanup(lambda d=deployment_id: _settle(cd, d))
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return deployment_id, _status(cd, deployment_id, max(30.0, min(240.0, left - 60.0)))


def _error(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetDeploymentTarget on a Lambda deployment refuses a bare function name with
    InvalidInstanceNameException; the same function named with its alias returns the target.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    cd = ctx.client("codedeploy")

    fn = ctx.unique_name("sim2real-cdbn-fn-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    _, exec_arn = _role(ctx, iam, "sim2real-cdbn-exec-", "lambda.amazonaws.com")
    deploy_role, deploy_arn = _role(ctx, iam, "sim2real-cdbn-deploy-", "codedeploy.amazonaws.com")
    iam.put_role_policy(RoleName=deploy_role, PolicyName="alias-shift", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [
            "lambda:GetAlias", "lambda:UpdateAlias", "lambda:GetFunction",
            "lambda:GetFunctionConfiguration"], "Resource": [fn_arn, f"{fn_arn}:*"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=deploy_role, PolicyName="alias-shift"), "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new role policy is effective; the retries below
    # cover the roles' first use, and this covers the deployment's own use of its role.
    time.sleep(10)

    _retry_on("InvalidParameterValueException", lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Handler="handler.main", Role=exec_arn,
        Code={"ZipFile": _bundle("def main(event, context):\n    return 'first'\n")},
        Publish=True, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.update_function_code(
        FunctionName=fn, ZipFile=_bundle("def main(event, context):\n    return 'second'\n"))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    second = lam.publish_version(FunctionName=fn)["Version"]
    assert second == "2", f"the second published version is {second!r}"
    lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion="1")

    app = ctx.unique_name("sim2real-cdbn-app-")
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-cdbn-dg-")
    _retry_on("InvalidRoleException", lambda: cd.create_deployment_group(
        applicationName=app, deploymentGroupName=group, serviceRoleArn=deploy_arn,
        deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce",
        deploymentStyle={"deploymentType": "BLUE_GREEN",
                         "deploymentOption": "WITH_TRAFFIC_CONTROL"}))

    deployment_id, first = _deploy(ctx, cd, app, group, _spec(fn, "1", "2"))
    assert (first["status"], first.get("errorInformation")) == ("Succeeded", None), (
        f"the deployment ended {first['status']!r}: {first.get('errorInformation')!r}")

    target_id = f"{fn}:{_ALIAS}"
    found = cd.get_deployment_target(deploymentId=deployment_id, targetId=target_id)[
        "deploymentTarget"]
    assert found.get("deploymentTargetType") == "LambdaTarget", f"target: {found!r}"
    lambda_target = found["lambdaTarget"]
    assert (lambda_target.get("targetId"), lambda_target.get("targetArn"),
            lambda_target.get("status")) == (target_id, f"{fn_arn}:{_ALIAS}", "Succeeded"), (
        f"the alias-qualified target reads {lambda_target!r}")

    got = _error(lambda: cd.get_deployment_target(deploymentId=deployment_id, targetId=fn))
    assert got == ("InvalidInstanceNameException",
                   f"Invalid id {fn} for Lambda deployment, valid Id should be in format "
                   "<function-name>:<alias-name>"), f"a bare function name: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
