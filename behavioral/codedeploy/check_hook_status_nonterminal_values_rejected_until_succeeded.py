"""hook-status-nonterminal-values-rejected-until-succeeded."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'hook-status-nonterminal-values-rejected-until-succeeded'
GROUP = 'lifecycle-hooks'
SERVICES = ['codedeploy']

_ALIAS = "serving"
_LABEL = {"Key": "sim2real", "Value": "codedeploy-hook-status"}
_FINISHED = {"Succeeded", "Failed", "Stopped"}
_REFUSED = ("Pending", "InProgress", "Unknown")
_MARKER = "codedeploy-hook-invocation"
_HOOK_SRC = (
    "import json\n\n"
    "def handler(event, context):\n"
    f"    print(json.dumps({{'{_MARKER}': event}}))\n"
    "    return None\n"
)
_TARGET_SRC = "def handler(event, context):\n    return 'release'\n"


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the codes in ``gone_codes`` count as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return runner


def _wait_for(probe, describe: str, limit_s: float = 180.0, step_s: float = 2.0):
    """Return ``probe()``'s first truthy answer, raising once ``limit_s`` has passed."""
    stop_at = time.monotonic() + limit_s
    while True:
        answer = probe()
        if answer:
            return answer
        if time.monotonic() > stop_at:
            raise AssertionError(f"{describe} did not happen within {limit_s}s")
        time.sleep(step_s)


def _reap_log_group(logs, name: str, clean_reads: int = 3, limit_s: float = 180.0) -> None:
    """Delete ``name`` until it reads absent ``clean_reads`` times in a row."""
    stop_at = time.monotonic() + limit_s
    absent = 0
    while absent < clean_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < clean_reads:
            if time.monotonic() > stop_at:
                raise AssertionError(f"log group {name} kept reappearing for {limit_s}s")
            time.sleep(2)


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the report was accepted: {answer!r}")


def _role(ctx, iam, trusted: str, statements: list) -> str:
    """A role ``trusted`` may assume, holding one inline policy made of ``statements``."""
    name = ctx.unique_name("sim2real-cdhk-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": trusted}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grants", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grants"), "NoSuchEntity"))
    return arn


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _settled(lam, name: str) -> bool:
    cfg = lam.get_function_configuration(FunctionName=name)
    assert cfg.get("State") != "Failed" and cfg.get("LastUpdateStatus") != "Failed", (
        f"function setup failed: {cfg.get('StateReason')!r} {cfg.get('LastUpdateStatusReason')!r}")
    return cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") == "Successful"


def _function(ctx, lam, logs, name: str, role_arn: str, source: str) -> None:
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _package(source)},
                                Environment={"Variables": {"RELEASE": "1"}},
                                Tags={_LABEL["Key"]: _LABEL["Value"]})
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(lambda: _settled(lam, name), f"function {name} to become active")


def _status(cd, deployment_id: str) -> str:
    return cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]


def _finish(cd, deployment_id: str) -> str:
    return _wait_for(lambda: (lambda s: s if s in _FINISHED else None)(_status(cd, deployment_id)),
                     f"deployment {deployment_id} to finish", limit_s=240.0)


def _stop_if_running(cd, deployment_id: str) -> None:
    if _status(cd, deployment_id) not in _FINISHED:
        cd.stop_deployment(deploymentId=deployment_id)
    _finish(cd, deployment_id)


def _invocation(logs, hook: str, deployment_id: str) -> dict:
    """The event CodeDeploy handed the hook for ``deployment_id``, as the hook logged it."""
    def read():
        try:
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=f"/aws/lambda/{hook}", filterPattern=f'"{deployment_id}"')
            for page in pages:
                for line in page["events"]:
                    text = line["message"].strip()
                    if text.startswith("{") and _MARKER in text:
                        return json.loads(text)[_MARKER]
        except ClientError as exc:
            # The log group appears only after the hook's first invocation.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        return None

    return _wait_for(read, "the BeforeAllowTraffic hook invocation", limit_s=240.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Reporting a hook execution as Pending, InProgress or Unknown is refused with
    InvalidLifecycleEventHookExecutionStatusException and holds the alias; Succeeded then ends it.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_PutLifecycleEventHookExecutionStatus.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cd = ctx.client("codedeploy")

    target = ctx.unique_name("sim2real-cdhk-rel-")[:64]
    hook = ctx.unique_name("sim2real-cdhk-hook-")[:64]
    arn_of = lambda n: f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{n}"  # noqa: E731
    runner_role = _role(ctx, iam, "lambda.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{n}:*"
                     for n in (target, hook)]}])
    deployer_role = _role(ctx, iam, "codedeploy.amazonaws.com", [
        {"Effect": "Allow", "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                                       "lambda:GetProvisionedConcurrencyConfig"],
         "Resource": [arn_of(target), f"{arn_of(target)}:*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": [arn_of(hook), f"{arn_of(hook)}:*"]}])

    _function(ctx, lam, logs, hook, runner_role, _HOOK_SRC)
    _function(ctx, lam, logs, target, runner_role, _TARGET_SRC)
    before = lam.publish_version(FunctionName=target)["Version"]
    lam.update_function_configuration(FunctionName=target,
                                      Environment={"Variables": {"RELEASE": "2"}})
    _wait_for(lambda: _settled(lam, target), "the second release to apply")
    after = lam.publish_version(FunctionName=target)["Version"]
    assert before != after, f"both publishes returned version {before!r}"
    lam.create_alias(FunctionName=target, Name=_ALIAS, FunctionVersion=before)

    app = ctx.unique_name("sim2real-cdhk-app-")
    cd.create_application(applicationName=app, computePlatform="Lambda", tags=[_LABEL])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-cdhk-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=deployer_role,
                deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce",
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"})
            break
        except ClientError as exc:
            # CodeDeploy refuses a service role it cannot assume yet.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    spec = {"version": 0.0,
            "Resources": [{"release": {"Type": "AWS::Lambda::Function", "Properties": {
                "Name": target, "Alias": _ALIAS, "CurrentVersion": before,
                "TargetVersion": after}}}],
            "Hooks": [{"BeforeAllowTraffic": hook}]}
    deployment_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": json.dumps(spec)}})["deploymentId"]
    ctx.on_cleanup(lambda: _stop_if_running(cd, deployment_id))

    event = _invocation(logs, hook, deployment_id)
    assert event.get("DeploymentId") == deployment_id, (
        f"the hook event names another deployment; its keys are {sorted(event)!r}")
    execution = event.get("LifecycleEventHookExecutionId")
    assert isinstance(execution, str) and len(execution) >= 20, (
        f"the hook event carries no execution id; its keys are {sorted(event)!r}")

    for status in _REFUSED:
        got = _refusal(lambda s=status: cd.put_lifecycle_event_hook_execution_status(
            deploymentId=deployment_id, lifecycleEventHookExecutionId=execution, status=s))
        assert got == ("InvalidLifecycleEventHookExecutionStatusException",
                       f"Unsupported Container lifecycle event hook execution status {status}"), (
            f"reporting {status} answered {got!r}")

    pending = _status(cd, deployment_id)
    assert pending not in _FINISHED, f"refused reports still ended the deployment: {pending!r}"
    held = lam.get_alias(FunctionName=target, Name=_ALIAS)
    assert held["FunctionVersion"] == before and not held.get("RoutingConfig"), (
        f"refused reports moved the alias to {held['FunctionVersion']!r} "
        f"with routing {held.get('RoutingConfig')!r}")

    accepted = cd.put_lifecycle_event_hook_execution_status(
        deploymentId=deployment_id, lifecycleEventHookExecutionId=execution, status="Succeeded")
    assert accepted.get("lifecycleEventHookExecutionId") == execution, (
        "the Succeeded report did not echo the execution it was sent for")
    final = _finish(cd, deployment_id)
    assert final == "Succeeded", f"after the Succeeded report the deployment ended {final!r}"
    moved = lam.get_alias(FunctionName=target, Name=_ALIAS)
    assert moved["FunctionVersion"] == after, (
        f"the finished deployment left the alias on {moved['FunctionVersion']!r}, not {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
