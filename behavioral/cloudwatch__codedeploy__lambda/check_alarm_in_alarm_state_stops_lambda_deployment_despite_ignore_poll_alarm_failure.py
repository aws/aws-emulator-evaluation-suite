"""alarm-in-alarm-state-stops-lambda-deployment-despite-ignore-poll-alarm-failure."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-in-alarm-state-stops-lambda-deployment-despite-ignore-poll-alarm-failure"
GROUP = "lifecycle"
SERVICES = ["cloudwatch", "codedeploy", "lambda"]

DONE = ("Succeeded", "Failed", "Stopped")
ALIAS = "live"
CONFIG = "CodeDeployDefault.LambdaAllAtOnce"
STOP_CODE = "ALARM_ACTIVE"


def _zip_handler(marker):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", f"def handler(event, context):\n    return {marker!r}\n")
    return buf.getvalue()


def _teardown(undo, *not_found):
    """A cleanup that raises unless the delete succeeds or answers one of ``not_found``."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _left(ctx, cap_s):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap_s, left - 10.0))


def _role(ctx, iam, principal, policy):
    """A role trusted by ``principal`` holding one inline policy (or none)."""
    name = ctx.unique_name("sim2real-xsvc-cdalarm-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), arn

    def _drop():
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchEntity"))
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName="deploy",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": policy}))
    return arn


def _function(ctx, lam, role_arn):
    """A function with versions 1, 2 and 3 and an alias on version 1."""
    fn = ctx.unique_name("sim2real-xsvc-cdalarm-fn-")[:64]
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip_handler("one")}, Publish=False,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new execution role takes a few seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    versions = []
    for marker in ("one", "two", "three"):
        if marker != "one":
            lam.get_waiter("function_updated_v2").wait(
                FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
            lam.update_function_code(FunctionName=fn, ZipFile=_zip_handler(marker))
        lam.get_waiter("function_updated_v2").wait(
            FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
        versions.append(lam.publish_version(FunctionName=fn)["Version"])
    assert versions == ["1", "2", "3"], f"published versions were {versions!r}"
    lam.create_alias(FunctionName=fn, Name=ALIAS, FunctionVersion="1")
    return fn


def _appspec(fn, current, target):
    return json.dumps({"version": 0.0, "Resources": [{"fn": {
        "Type": "AWS::Lambda::Function",
        "Properties": {"Name": fn, "Alias": ALIAS, "CurrentVersion": current,
                       "TargetVersion": target}}}]})


def _set_alarm(ctx, cw, alarm, state):
    """Drive the alarm to ``state`` and poll DescribeAlarms until it reads that state."""
    cw.set_alarm_state(AlarmName=alarm, StateValue=state, StateReason=f"set to {state}")
    deadline = time.monotonic() + _left(ctx, 60)
    while True:
        got = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"]
        value = got[0]["StateValue"] if got else None
        if value == state:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"alarm {alarm!r} reads {value!r}, expected {state!r}")
        time.sleep(1)


def _deploy(ctx, cd, app, group, fn, current, target):
    """Create one deployment, register its stop, and poll it to a terminal status."""
    dep = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": _appspec(fn, current, target)}})["deploymentId"]
    assert re.fullmatch(r"d-[A-Z0-9]{9}", dep), f"deployment id has shape {dep!r}"

    def _stop():
        try:
            cd.stop_deployment(deploymentId=dep)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
                raise
        end = time.monotonic() + 120
        while cd.get_deployment(deploymentId=dep)["deploymentInfo"]["status"] not in DONE:
            if time.monotonic() > end:
                raise AssertionError(f"deployment {dep} never reached a terminal status")
            time.sleep(2)

    ctx.on_cleanup(_stop)
    deadline = time.monotonic() + _left(ctx, 300)
    while True:
        info = cd.get_deployment(deploymentId=dep)["deploymentInfo"]
        if info["status"] in DONE:
            return dep, info
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {dep} still {info['status']!r} at its deadline")
        time.sleep(2)


def _alias_version(lam, fn):
    return lam.get_alias(FunctionName=fn, Name=ALIAS)["FunctionVersion"]


@tags("axis:rejection", "cap:c4", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ignorePollAlarmFailure only excuses an alarm CodeDeploy cannot read: an alarm that reads
    ALARM still stops the Lambda deployment with ALARM_ACTIVE and the alias stays put, and the
    identical deployment succeeds once the alarm reads OK.
    """
    cd = ctx.client("codedeploy")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    exec_role = _role(ctx, iam, "lambda.amazonaws.com", None)
    deploy_role = _role(ctx, iam, "codedeploy.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["lambda:GetAlias", "lambda:UpdateAlias", "lambda:GetFunction",
                   "lambda:GetProvisionedConcurrencyConfig", "cloudwatch:DescribeAlarms"],
        "Resource": "*"}])
    fn = _function(ctx, lam, exec_role)

    alarm = ctx.unique_name("sim2real-xsvc-cdalarm-")
    # No datapoints are published; 'ignore' keeps whatever state SetAlarmState gives it.
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace="Sim2Real/CodeDeployGate", MetricName="Unpublished",
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="ignore",
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    _set_alarm(ctx, cw, alarm, "OK")

    app = ctx.unique_name("sim2real-xsvc-cdalarm-app-")
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-xsvc-cdalarm-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=deploy_role,
                deploymentConfigName=CONFIG,
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"},
                alarmConfiguration={"enabled": True, "ignorePollAlarmFailure": True,
                                    "alarms": [{"name": alarm}]},
                autoRollbackConfiguration={"enabled": False},
                tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # CodeDeploy checks it can assume the new role, which IAM propagates late.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=group),
        "ApplicationDoesNotExistException", "DeploymentGroupDoesNotExistException"))
    cfg = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)[
        "deploymentGroupInfo"]["alarmConfiguration"]
    assert cfg == {"enabled": True, "ignorePollAlarmFailure": True,
                   "alarms": [{"name": alarm}]}, f"stored alarmConfiguration is {cfg!r}"

    # Positive control: with the alarm OK the group deploys version 2.
    for attempt in range(5):
        ok_id, ok = _deploy(ctx, cd, app, group, fn, "1", "2")
        code = (ok.get("errorInformation") or {}).get("code")
        # The service role's permissions can reach CodeDeploy after the role itself does.
        if ok["status"] == "Succeeded" or code != "IAM_ROLE_PERMISSIONS" or attempt == 4:
            break
        time.sleep(2 * (attempt + 1))
    assert ok["status"] == "Succeeded", (
        f"control deployment {ok_id} with the alarm OK ended {ok['status']!r}: "
        f"{ok.get('errorInformation')!r}")
    assert _alias_version(lam, fn) == "2", "control deployment did not move the alias to 2"

    # Break one thing: the alarm reads ALARM.
    _set_alarm(ctx, cw, alarm, "ALARM")
    stop_id, stopped = _deploy(ctx, cd, app, group, fn, "2", "3")
    err = stopped.get("errorInformation") or {}
    assert (stopped["status"], err.get("code")) == ("Stopped", STOP_CODE), (
        f"deployment {stop_id} with the alarm in ALARM ended {stopped['status']!r} with "
        f"{err!r}, expected Stopped/{STOP_CODE} although ignorePollAlarmFailure is true")
    expected_msg = (
        "One or more alarms have been activated according to the Amazon CloudWatch metrics "
        f"you selected, and the affected deployments have been stopped. Activated alarms: "
        f"<{alarm}>")
    assert err.get("message") == expected_msg, f"stop message was {err.get('message')!r}"
    held = _alias_version(lam, fn)
    assert held == "2", f"the alias moved to {held!r} under a stopped deployment, expected '2'"

    # Restore: the alarm reads OK and the identical deployment succeeds.
    _set_alarm(ctx, cw, alarm, "OK")
    redo_id, redo = _deploy(ctx, cd, app, group, fn, "2", "3")
    assert redo["status"] == "Succeeded", (
        f"deployment {redo_id} after the alarm returned to OK ended {redo['status']!r}: "
        f"{redo.get('errorInformation')!r}")
    final = _alias_version(lam, fn)
    assert final == "3", f"alias reads {final!r} after the restored deployment, expected '3'"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
