"""hook-status-for-execution-id-not-issued-rejected-and-traffic-held."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'hook-status-for-execution-id-not-issued-rejected-and-traffic-held'
GROUP = 'lifecycle'
SERVICES = ['codedeploy']

_TAG_VALUE = "codedeploy-hook-id"
_TERMINAL = {"Succeeded", "Failed", "Stopped"}

# The hook only writes the identifiers CodeDeploy hands it to its log; the check reports the status.
_HOOK_SRC = (
    "import json\n"
    "def handler(event, context):\n"
    "    print('HOOK-EVENT ' + json.dumps({k: event.get(k) for k in\n"
    "        ('DeploymentId', 'LifecycleEventHookExecutionId')}))\n"
    "    return {'ok': True}\n"
)
_TARGET_SRC = "def handler(event, context):\n    return {'release': 'any'}\n"


def _zip(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _poll(read, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _role(ctx, iam, label: str, service: str, policy: dict) -> str:
    name = ctx.unique_name(f"sim2real-cdh-{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, name: str, role_arn: str, src: str) -> str:
    """CreateFunction, retried while the new execution role is not yet assumable by Lambda."""
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(src)}, Timeout=10, Tags={"sim2real": _TAG_VALUE},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _hook_event(logs, group: str, deployment_id: str) -> dict:
    """The identifiers the hook logged for ``deployment_id``, or {} while none is logged."""
    try:
        events = logs.filter_log_events(logGroupName=group, filterPattern='"HOOK-EVENT"')["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {}
        raise
    for ev in events:
        body = json.loads(ev["message"].split("HOOK-EVENT ", 1)[1])
        if body.get("DeploymentId") == deployment_id:
            return body
    return {}


def _stop_if_running(cd, deployment_id: str, budget_s: float) -> None:
    status = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]
    if status in _TERMINAL:
        return
    cd.stop_deployment(deploymentId=deployment_id, autoRollbackEnabled=False)
    _poll(lambda: cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]
          in _TERMINAL, "the stopped deployment to finish", budget_s)


def _create_group(cd, **kwargs) -> None:
    """CreateDeploymentGroup, retried while the new service role is not yet assumable."""
    for attempt in range(8):
        try:
            cd.create_deployment_group(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A BeforeAllowTraffic status report naming an execution id the deployment never issued is refused
    with InvalidLifecycleEventHookExecutionIdException and shifts no traffic; the issued id completes it.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_PutLifecycleEventHookExecutionStatus.html
    """
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    target = ctx.unique_name("sim2real-cdh-target-")[:64]
    hook = ctx.unique_name("sim2real-cdh-hook-")[:64]
    log_group = f"/aws/lambda/{hook}"
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    log_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"
    exec_role = _role(ctx, iam, "fn", "lambda.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": [log_arn, f"{log_arn}:*"]}],
    })

    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    hook_arn = _create_function(ctx, lam, hook, exec_role, _HOOK_SRC)
    target_arn = _create_function(ctx, lam, target, exec_role, _TARGET_SRC)
    v1 = lam.publish_version(FunctionName=target)["Version"]
    lam.update_function_configuration(FunctionName=target, Description="second release")
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=target, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    v2 = lam.publish_version(FunctionName=target)["Version"]
    assert (v1, v2) == ("1", "2"), f"published versions were {(v1, v2)!r}"
    lam.create_alias(FunctionName=target, Name="live", FunctionVersion=v1)
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=target, Name="live"),
                             "ResourceNotFoundException"))

    service_role = _role(ctx, iam, "cd", "codedeploy.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                                           "lambda:GetFunction",
                                           "lambda:GetProvisionedConcurrencyConfig"],
             "Resource": [target_arn, f"{target_arn}:*"]},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction",
             "Resource": [hook_arn, f"{hook_arn}:*"]},
        ],
    })

    app = ctx.unique_name("sim2real-cdh-app-")
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    dg = ctx.unique_name("sim2real-cdh-dg-")
    _create_group(
        cd, applicationName=app, deploymentGroupName=dg, serviceRoleArn=service_role,
        deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce",
        deploymentStyle={"deploymentType": "BLUE_GREEN", "deploymentOption": "WITH_TRAFFIC_CONTROL"},
    )
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=dg),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))

    appspec = {
        "version": 0.0,
        "Resources": [{"release": {"Type": "AWS::Lambda::Function", "Properties": {
            "Name": target, "Alias": "live", "CurrentVersion": v1, "TargetVersion": v2}}}],
        "Hooks": [{"BeforeAllowTraffic": hook}],
    }
    deployment_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=dg,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": json.dumps(appspec)}},
    )["deploymentId"]
    assert isinstance(deployment_id, str) and deployment_id.startswith("d-"), (
        f"deployment id has an unexpected shape: {deployment_id!r}"
    )
    ctx.on_cleanup(lambda: _stop_if_running(cd, deployment_id, 300.0))

    issued = _poll(lambda: _hook_event(logs, log_group, deployment_id),
                   "the BeforeAllowTraffic hook to be invoked", _budget(ctx, 300.0))
    real_id = issued.get("LifecycleEventHookExecutionId")
    assert isinstance(real_id, str) and len(real_id) > 20, (
        f"the hook received no usable execution id: {issued!r}"
    )

    fake_id = real_id[::-1]
    try:
        answer = cd.put_lifecycle_event_hook_execution_status(
            deploymentId=deployment_id, lifecycleEventHookExecutionId=fake_id, status="Succeeded")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a status report for an id never issued was accepted: {answer!r}")
    assert got == (
        "InvalidLifecycleEventHookExecutionIdException",
        "The lifecycleEventHookExecutionId is invalid",
    ), f"the report for an id never issued answered {got!r}"

    alias = lam.get_alias(FunctionName=target, Name="live")
    assert alias["FunctionVersion"] == v1 and not alias.get("RoutingConfig"), (
        f"traffic moved before the hook completed: {alias!r}"
    )

    done = cd.put_lifecycle_event_hook_execution_status(
        deploymentId=deployment_id, lifecycleEventHookExecutionId=real_id, status="Succeeded")
    assert done.get("lifecycleEventHookExecutionId") == real_id, (
        f"the accepted report echoed a different execution id: {done!r}"
    )
    final = _poll(
        lambda: (lambda s: s if s in _TERMINAL else None)(
            cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]),
        "the deployment to finish", _budget(ctx, 300.0))
    assert final == "Succeeded", f"the deployment ended {final!r} after the issued id reported"
    alias = lam.get_alias(FunctionName=target, Name="live")
    assert alias["FunctionVersion"] == v2, (
        f"the alias points at {alias['FunctionVersion']!r} after the deployment, expected {v2!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
