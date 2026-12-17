"""hook-reported-skipped-status-rejected-until-succeeded."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hook-reported-skipped-status-rejected-until-succeeded"
GROUP = "lifecycle-hooks"
SERVICES = ["codedeploy", "lambda"]

_ALIAS = "live"
_DONE = ("Succeeded", "Failed", "Stopped")
# A deployment id is d- and nine upper-case letters or digits; a hook execution id an opaque
# base64 token.
_DEPLOYMENT_ID = re.compile(r"^d-[A-Z0-9]{9}$")
_EXECUTION_ID = re.compile(r"^[A-Za-z0-9+/=_-]{20,}$")

# The release under deployment answers with the revision baked into its code.
_RELEASE_SRC = "def handler(event, context):\n    return {'revision': %d}\n"

# The hook only records what CodeDeploy hands it; the status is reported by the caller.
_HOOK_SRC = (
    "import json\n\n"
    "def handler(event, context):\n"
    "    print(json.dumps({'hook_event': event}))\n"
    "    return {'seen': True}\n"
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=150.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _role(ctx, iam, prefix, principal, statements):
    """A role trusted by ``principal`` carrying one inline policy of ``statements``."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _settle(lam, name):
    """Wait until the function is Active and its last update finished."""
    deadline = time.monotonic() + 120
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf.get("State") == "Active" and conf.get("LastUpdateStatus") == "Successful":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} did not settle: {conf.get('State')!r} "
                                 f"{conf.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _function(ctx, lam, logs, name, role_arn, source):
    """Create ``name`` once its role is assumable by Lambda; its log group is reaped after it."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                Handler="main.handler", Code={"ZipFile": _zip(source)},
                                Timeout=10, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is refused until IAM propagates it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _settle(lam, name)


def _serve(lam, name):
    out = lam.invoke(FunctionName=name, Qualifier=_ALIAS)
    assert "FunctionError" not in out, f"the alias invoke failed: {out.get('FunctionError')!r}"
    return json.loads(out["Payload"].read())


def _status(cd, deployment_id):
    return cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]


def _wait_done(cd, deployment_id, budget_s=300):
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(cd, deployment_id)
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment never finished; last status {status!r}")
        time.sleep(2)


def _stop(cd, deployment_id):
    """Stop a deployment still running and wait until it is finished."""
    try:
        cd.stop_deployment(deploymentId=deployment_id, autoRollbackEnabled=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
            raise
    _wait_done(cd, deployment_id, budget_s=120)


def _hook_event(logs, hook, deployment_id, budget_s=240):
    """The event CodeDeploy invoked the hook with for ``deployment_id``, read from its log."""
    group = f"/aws/lambda/{hook}"
    deadline = time.monotonic() + budget_s
    while True:
        try:
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern=f'"{deployment_id}"')
            for page in pages:
                for ev in page["events"]:
                    msg = ev["message"].strip()
                    if msg.startswith("{") and "hook_event" in msg:
                        return json.loads(msg)["hook_event"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the hook logged no invocation for the deployment in {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A BeforeAllowTraffic hook's report of Skipped is refused and holds traffic on the old version;
    only a Succeeded report for the same execution lets the alias serve the new one.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/tutorial-lambda-sam-create-lambda-before-traffic.html
    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_PutLifecycleEventHookExecutionStatus.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cd = ctx.client("codedeploy")
    prefix = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
    release = ctx.unique_name("sim2real-xsvc-rel-")
    hook = ctx.unique_name("sim2real-xsvc-hook-")

    exec_arn = _role(ctx, iam, "sim2real-xsvc-fn-", "lambda.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{n}:*"
                     for n in (release, hook)]}])
    deployer_arn = _role(ctx, iam, "sim2real-xsvc-cd-", "codedeploy.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                    "lambda:GetProvisionedConcurrencyConfig"],
         "Resource": [prefix + release, prefix + release + ":*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": [prefix + hook, prefix + hook + ":*"]}])

    _function(ctx, lam, logs, hook, exec_arn, _HOOK_SRC)
    _function(ctx, lam, logs, release, exec_arn, _RELEASE_SRC % 1)
    old = lam.publish_version(FunctionName=release)["Version"]
    lam.update_function_code(FunctionName=release, ZipFile=_zip(_RELEASE_SRC % 2))
    _settle(lam, release)
    new = lam.publish_version(FunctionName=release)["Version"]
    lam.create_alias(FunctionName=release, Name=_ALIAS, FunctionVersion=old)
    assert _serve(lam, release) == {"revision": 1}, "the alias did not serve the old version"

    app = ctx.unique_name("sim2real-xsvc-app-")
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-xsvc-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=deployer_arn,
                deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce",
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"})
            break
        except ClientError as exc:
            # CodeDeploy refuses a service role it cannot assume yet.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    appspec = {"version": 0.0,
               "Resources": [{"release": {"Type": "AWS::Lambda::Function", "Properties": {
                   "Name": release, "Alias": _ALIAS,
                   "CurrentVersion": old, "TargetVersion": new}}}],
               "Hooks": [{"BeforeAllowTraffic": hook}]}
    deployment_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": json.dumps(appspec)}})["deploymentId"]
    ctx.on_cleanup(lambda: _stop(cd, deployment_id))
    assert _DEPLOYMENT_ID.fullmatch(deployment_id), (
        f"the deployment id is not d- and nine characters: {len(deployment_id)} chars")

    event = _hook_event(logs, hook, deployment_id)
    assert event.get("DeploymentId") == deployment_id, (
        f"the hook was invoked for another deployment: {sorted(event)!r}")
    execution_id = event.get("LifecycleEventHookExecutionId")
    assert isinstance(execution_id, str) and _EXECUTION_ID.fullmatch(execution_id), (
        f"the hook event's execution id is not a base64 token: {sorted(event)!r}")

    refused_status = "Skipped"
    got = _refusal(lambda: cd.put_lifecycle_event_hook_execution_status(
        deploymentId=deployment_id, lifecycleEventHookExecutionId=execution_id,
        status=refused_status))
    assert got == ("InvalidLifecycleEventHookExecutionStatusException",
                   f"Unsupported Container lifecycle event hook execution status {refused_status}"
                   ), f"a {refused_status} report answered {got!r}"

    status = _status(cd, deployment_id)
    assert status not in _DONE, f"a refused report still finished the deployment: {status!r}"
    held = lam.get_alias(FunctionName=release, Name=_ALIAS)
    assert held["FunctionVersion"] == old and not held.get("RoutingConfig"), (
        f"a refused report moved the alias: {held['FunctionVersion']!r} "
        f"{held.get('RoutingConfig')!r}")
    assert _serve(lam, release) == {"revision": 1}, "traffic left the old version after a refusal"

    accepted = cd.put_lifecycle_event_hook_execution_status(
        deploymentId=deployment_id, lifecycleEventHookExecutionId=execution_id,
        status="Succeeded")
    assert accepted.get("lifecycleEventHookExecutionId") == execution_id, (
        "a Succeeded report did not echo the execution it reported for")
    final = _wait_done(cd, deployment_id)
    assert final == "Succeeded", f"the deployment ended {final!r} after a Succeeded report"
    moved = lam.get_alias(FunctionName=release, Name=_ALIAS)
    assert moved["FunctionVersion"] == new, (
        f"the alias stayed on {moved['FunctionVersion']!r}, expected the target version")
    assert _serve(lam, release) == {"revision": 2}, "the alias did not serve the new version"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
