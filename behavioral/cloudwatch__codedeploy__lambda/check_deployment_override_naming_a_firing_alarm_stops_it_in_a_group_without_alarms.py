"""deployment-override-naming-a-firing-alarm-stops-it-in-a-group-without-alarms."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-override-naming-a-firing-alarm-stops-it-in-a-group-without-alarms"
GROUP = "alarm-override"
SERVICES = ["cloudwatch", "codedeploy", "lambda"]

_TERMINAL = ("Succeeded", "Failed", "Stopped")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _role(ctx, prefix: str, principal: str, statements: list | None) -> str:
    """A role ``principal`` may assume, with ``statements`` as its only inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _zip(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", f"def handler(event, context):\n    return {marker!r}\n")
    return buf.getvalue()


def _function_versions(ctx, lam, count: int):
    """A function with ``count`` published versions and an alias on the first one."""
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-cdal-fn-")[:64]
    role = _role(ctx, "sim2real-xsvc-cdal-fnrole-", "lambda.amazonaws.com", None)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role,
                                Handler="app.handler", Code={"ZipFile": _zip("release-1")},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    versions = []
    for n in range(1, count + 1):
        if n > 1:
            _wait_for(lambda: lam.get_function_configuration(FunctionName=fn),
                      lambda c: c.get("LastUpdateStatus") == "Successful", "code update", 120)
            lam.update_function_code(FunctionName=fn, ZipFile=_zip(f"release-{n}"))
        _wait_for(lambda: lam.get_function_configuration(FunctionName=fn),
                  lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") == "Successful",
                  "function ready", 120)
        versions.append(lam.publish_version(FunctionName=fn)["Version"])
    alias = "live"
    lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=versions[0])
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=alias),
                             "ResourceNotFoundException"))
    return fn, alias, versions


def _codedeploy_role(ctx) -> str:
    """The service role CodeDeploy shifts this check's function aliases with."""
    fns = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:sim2real-xsvc-cdal-fn-*"
    return _role(ctx, "sim2real-xsvc-cdal-cdrole-", "codedeploy.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["lambda:GetAlias", "lambda:UpdateAlias", "lambda:GetFunction",
                   "lambda:GetProvisionedConcurrencyConfig", "lambda:InvokeFunction"],
        "Resource": fns,
    }, {"Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "*"}])


def _deployment_group(ctx, cd, role: str, app: str, alarms: dict | None):
    """Lambda application ``app`` and an all-at-once deployment group."""
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-xsvc-cdal-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=role,
                deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce",
                alarmConfiguration=alarms or {"enabled": False, "alarms": []},
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"},
                tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # CodeDeploy refuses a role it cannot assume yet; IAM propagation has no signal.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=group),
        "ApplicationDoesNotExistException", "DeploymentGroupDoesNotExistException"))
    # fixed-wait: IAM propagation; a deployment started on a role CodeDeploy's workers cannot
    # see yet fails, and IAM exposes no signal that the role is visible to them.
    time.sleep(10)
    return app, group


def _alarm(ctx, cw, firing: bool) -> str:
    """An alarm on an unpublished metric, held in ALARM (missing data breaches) or OK."""
    name = ctx.unique_name("sim2real-xsvc-cdal-alarm-")
    cw.put_metric_alarm(
        AlarmName=name, Namespace="Sim2Real/DeploymentGuard", MetricName=name,
        Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        TreatMissingData="breaching" if firing else "notBreaching",
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[name]), "ResourceNotFound"))
    want = "ALARM" if firing else "OK"
    cw.set_alarm_state(AlarmName=name, StateValue=want, StateReason="held for the deployment")
    _wait_for(lambda: cw.describe_alarms(AlarmNames=[name])["MetricAlarms"],
              lambda a: bool(a) and a[0]["StateValue"] == want, f"alarm in {want}", 120)
    return name


def _deploy(ctx, cd, app, group, spec: str, **extra) -> tuple:
    """Create a deployment of ``spec`` and wait for its terminal state."""
    dep = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "AppSpecContent", "appSpecContent": {"content": spec}},
        **extra)["deploymentId"]
    left = ctx.time_left()
    left = 900.0 if left is None else left
    info = _wait_for(lambda: cd.get_deployment(deploymentId=dep)["deploymentInfo"],
                     lambda i: i.get("status") in _TERMINAL, "deployment end",
                     max(30.0, min(300.0, left - 120)))
    return dep, info


def _appspec(fn: str, alias: str, current: str, target: str) -> str:
    return json.dumps({"version": 0.0, "Resources": [{"target": {
        "Type": "AWS::Lambda::Function",
        "Properties": {"Name": fn, "Alias": alias, "CurrentVersion": current,
                       "TargetVersion": target}}}]})


@tags("axis:negative-delivery", "cap:c4", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """In a group with no alarms, a deployment whose overrideAlarmConfiguration names a firing
    alarm stops on ALARM_ACTIVE with the alias unmoved; one naming a quiet alarm succeeds.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_CreateDeployment.html
    """
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    role = _codedeploy_role(ctx)
    cw = ctx.client("cloudwatch")

    firing = _alarm(ctx, cw, True)
    quiet = _alarm(ctx, cw, False)
    fn, alias, (v1, v2, v3) = _function_versions(ctx, lam, 3)
    app, group = _deployment_group(ctx, cd, role, ctx.unique_name("sim2real-xsvc-cdal-app-"), None)

    _, info = _deploy(ctx, cd, app, group, _appspec(fn, alias, v1, v2),
                      overrideAlarmConfiguration={"enabled": True, "alarms": [{"name": quiet}]})
    assert info["status"] == "Succeeded", (
        f"control: the quiet-alarm override deployment ended {info['status']!r} with "
        f"{info.get('errorInformation')!r}")
    moved = lam.get_alias(FunctionName=fn, Name=alias)
    assert moved["FunctionVersion"] == v2, (
        f"control: the alias is on {moved['FunctionVersion']!r}, expected {v2!r}")

    _, held = _deploy(ctx, cd, app, group, _appspec(fn, alias, v2, v3),
                      overrideAlarmConfiguration={"enabled": True, "alarms": [{"name": firing}]})
    err = held.get("errorInformation") or {}
    assert (held["status"], err.get("code")) == ("Stopped", "ALARM_ACTIVE"), (
        f"the firing-alarm override deployment ended {held['status']!r} with {err!r}, "
        "expected Stopped by ALARM_ACTIVE")
    assert firing in (err.get("message") or ""), (
        f"the stop reason does not name the firing alarm: {err.get('message')!r}")
    override = held.get("overrideAlarmConfiguration") or {}
    assert [a["name"] for a in override.get("alarms", [])] == [firing], (
        f"the deployment records overrideAlarmConfiguration {override!r}")
    unmoved = lam.get_alias(FunctionName=fn, Name=alias)
    assert unmoved["FunctionVersion"] == v2, (
        f"the stopped deployment left the alias on {unmoved['FunctionVersion']!r}, not {v2!r}")
    assert not (unmoved.get("RoutingConfig") or {}).get("AdditionalVersionWeights"), (
        f"the stopped deployment left routing weights {unmoved.get('RoutingConfig')!r}")

    kept = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)[
        "deploymentGroupInfo"].get("alarmConfiguration") or {}
    assert not kept.get("enabled") and not kept.get("alarms"), (
        f"the override changed the group's alarm configuration to {kept!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
