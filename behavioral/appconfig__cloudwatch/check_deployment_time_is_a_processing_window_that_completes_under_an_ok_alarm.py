"""deployment-time-is-a-processing-window-that-completes-under-an-ok-alarm."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-time-is-a-processing-window-that-completes-under-an-ok-alarm"
GROUP = "deployment"
SERVICES = ["appconfig", "cloudwatch"]

_LABEL = {"sim2real": "appconfig-window"}
_LABEL_LIST = [{"Key": k, "Value": v} for k, v in _LABEL.items()]
_FINISHED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_ROLE_NOT_READY = "Unable to assume environment monitor role: "
_WINDOW_MIN = 2
_STEP = 50.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _through_window(ac, app: str, env: str, number: int) -> tuple[dict, set[float]]:
    """Poll a deployment to its end; return it and every PercentageComplete read on the way."""
    seen: set[float] = set()
    deadline = time.monotonic() + _WINDOW_MIN * 60 + 240
    while True:
        dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        seen.add(dep["PercentageComplete"])
        if dep["State"] in _FINISHED:
            return dep, seen
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} past its window")
        # poll-interval: a one-minute step needs no finer resolution, and fewer reads.
        time.sleep(5.0)


def _remove_app(ac, app: str, env: list[str], profile: list[str], version: list[int]) -> None:
    """Delete the hosted version, profile and environment, then the application."""
    gone = ("ResourceNotFoundException",)
    if version:
        _teardown(lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile[0], VersionNumber=version[0]),
            *gone)()
    if profile:
        _teardown(lambda: ac.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=profile[0],
            DeletionProtectionCheck="BYPASS"), *gone)()
    if env:
        _teardown(lambda: ac.delete_environment(
            ApplicationId=app, EnvironmentId=env[0], DeletionProtectionCheck="BYPASS"), *gone)()
    _teardown(lambda: ac.delete_application(ApplicationId=app), *gone)()


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-deployment-strategy.html
@tags("axis:happy-path", "cap:c4", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A two-minute deployment time is a window processed in 50% steps, not a timeout: under a
    monitoring alarm that stays OK the deployment runs the window out and completes.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-deployment-strategy.html
    """
    ac = ctx.client("appconfig")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-xsvc-acwin-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_LABEL_LIST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="watch", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="watch"),
                             "NoSuchEntity"))

    alarm = ctx.unique_name("sim2real-xsvc-win-")
    # Missing data counts as healthy, so the alarm stays OK for the whole window.
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace=ctx.unique_name("sim2real-xsvc-ns-"), MetricName="Latency",
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=500.0,
        ComparisonOperator="GreaterThanThreshold", TreatMissingData="notBreaching",
        Tags=_LABEL_LIST)
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    cw.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="healthy before the rollout")
    described = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]
    assert described["StateValue"] == "OK", f"the alarm starts {described['StateValue']!r}"

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acapp-"), Tags=_LABEL)["Id"]
    env: list[str] = []
    profile: list[str] = []
    version: list[int] = []
    ctx.on_cleanup(_teardown(lambda: _remove_app(ac, app, env, profile, version),
                             "ResourceNotFoundException"))
    env.append(ac.create_environment(
        ApplicationId=app, Name="staging", Tags=_LABEL,
        Monitors=[{"AlarmArn": described["AlarmArn"], "AlarmRoleArn": role_arn}])["Id"])
    profile.append(ac.create_configuration_profile(
        ApplicationId=app, Name="routing", LocationUri="hosted", Type="AWS.Freeform",
        Tags=_LABEL)["Id"])
    version.append(ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile[0], Content=b'{"weight":3}',
        ContentType="application/json")["VersionNumber"])
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acds-"), DeploymentDurationInMinutes=_WINDOW_MIN,
        GrowthFactor=_STEP, GrowthType="LINEAR", FinalBakeTimeInMinutes=0, ReplicateTo="NONE",
        Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(
        DeploymentStrategyId=strategy), "ResourceNotFoundException"))

    for attempt in range(4):
        number = ac.start_deployment(
            ApplicationId=app, EnvironmentId=env[0], ConfigurationProfileId=profile[0],
            ConfigurationVersion=str(version[0]), DeploymentStrategyId=strategy,
            Tags=_LABEL)["DeploymentNumber"]
        final, seen = _through_window(ac, app, env[0], number)
        if not any(e.get("Description", "").startswith(_ROLE_NOT_READY)
                   for e in final.get("EventLog", [])):
            break
        time.sleep(5.0 * (attempt + 1))
    else:
        raise AssertionError("the monitor role never became assumable for the environment")

    assert final["State"] == "COMPLETE", (
        f"a deployment under an OK alarm must complete once its window has run; it ended "
        f"{final['State']!r} with event log {final.get('EventLog')!r}"
    )
    assert final["PercentageComplete"] == 100.0, (
        f"the completed deployment reports PercentageComplete {final['PercentageComplete']!r}"
    )
    assert seen <= {0.0, _STEP, 100.0}, (
        f"a {_STEP}% linear window may only read 0, {_STEP} or 100 percent; read {sorted(seen)!r}"
    )
    kinds = [e["EventType"] for e in sorted(final["EventLog"], key=lambda e: e["OccurredAt"])]
    assert kinds.count("PERCENTAGE_UPDATED") == int(100.0 / _STEP), (
        f"a {_STEP}% linear window must log {int(100.0 / _STEP)} percentage steps: {kinds!r}"
    )
    assert kinds[-1] == "DEPLOYMENT_COMPLETED" and not any(k.startswith("ROLLBACK") for k in kinds), (
        f"the window must end in DEPLOYMENT_COMPLETED with no rollback: {kinds!r}"
    )
    ran = (final["CompletedAt"] - final["StartedAt"]).total_seconds()
    # elapsed-bound: the deployment time is a window the rollout is spread over, not a ceiling.
    assert ran >= _WINDOW_MIN * 60 - 30, (
        f"the deployment completed {ran:.0f}s after it started, inside its {_WINDOW_MIN}-minute window"
    )
    after = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["StateValue"]
    assert after == "OK", f"the monitoring alarm must still be OK after the window; reads {after!r}"
    state = ac.get_environment(ApplicationId=app, EnvironmentId=env[0])["State"]
    assert state == "ReadyForDeployment", f"the environment reads {state!r} after completion"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
