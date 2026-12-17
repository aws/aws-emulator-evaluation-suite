"""canary-10-percent-20-minutes-first-exponential-step-then-insufficient-data-rollback."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-10-percent-20-minutes-first-exponential-step-then-insufficient-data-rollback"
GROUP = "deployment"
SERVICES = ["appconfig", "cloudwatch"]

_STRATEGY = "AppConfig.Canary10Percent20Minutes"
_LABEL = {"sim2real": "appconfig-canary-ten"}
_LABEL_LIST = [{"Key": k, "Value": v} for k, v in _LABEL.items()]
_FINISHED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_ROLE_NOT_READY = "Unable to assume environment monitor role: "
_DURATION_S = 20 * 60
_GROWTH = 10.0


def _exponential_grid(growth: float) -> list[float]:
    """The percentages G*(2^N) an exponential rollout passes through, capped at 100."""
    grid: list[float] = []
    n = 0
    while not grid or grid[-1] < 100.0:
        grid.append(min(100.0, growth * 2 ** n))
        n += 1
    return grid


_GRID = _exponential_grid(_GROWTH)
_STEP_S = _DURATION_S / len(_GRID)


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


def _alarm_rule(cw, name: str, namespace: str, missing: str) -> None:
    """Create or update the monitored alarm with the given missing-data treatment."""
    cw.put_metric_alarm(
        AlarmName=name, Namespace=namespace, MetricName="Errors", Statistic="Sum", Period=60,
        EvaluationPeriods=1, Threshold=1.0, ComparisonOperator="GreaterThanOrEqualToThreshold",
        TreatMissingData=missing, Tags=_LABEL_LIST)


def _alarm_state(cw, name: str) -> str:
    return cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]["StateValue"]


def _stop_then_wait(ac, app: str, env: str, numbers: list[int]) -> None:
    """Stop any deployment still running and wait until each has finished."""
    for number in numbers:
        dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        if dep["State"] not in _FINISHED:
            ac.stop_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        deadline = time.monotonic() + 180
        while dep["State"] not in _FINISHED:
            if time.monotonic() > deadline:
                raise AssertionError(f"deployment {number} still {dep['State']!r} after a stop")
            time.sleep(2.0)
            dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)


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


def _first_step(ac, app: str, env: str, number: int) -> tuple[dict, list[float], float]:
    """Poll the deployment until its percentage first moves or it finishes.

    Returns that read, every percentage seen before it, and the seconds since the start.
    """
    started = time.monotonic()
    before: list[float] = []
    while True:
        dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        if dep["PercentageComplete"] > 0 or dep["State"] in _FINISHED:
            return dep, before, time.monotonic() - started
        before.append(dep["PercentageComplete"])
        if time.monotonic() - started > _STEP_S + 180:
            raise AssertionError(f"no step after {_STEP_S + 180}s; last read {dep!r}")
        # poll-interval: a four-minute step needs no finer resolution, and fewer reads.
        time.sleep(10.0)


# timing:real-time — schedule: 240 s https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-deployment-strategy-predefined.html
@tags("axis:happy-path", "cap:c4", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """AppConfig.Canary10Percent20Minutes holds a rollout at 0% for one interval of its exponential
    grid, steps to exactly 10%, and an alarm going to INSUFFICIENT_DATA rolls it back.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-deployment-strategy-predefined.html
    """
    ac = ctx.client("appconfig")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-xsvc-accan-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_LABEL_LIST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="describe-alarms", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="describe-alarms"), "NoSuchEntity"))

    alarm = ctx.unique_name("sim2real-xsvc-can-")
    namespace = ctx.unique_name("sim2real-xsvc-ns-")
    # Missing data counts as healthy, so the alarm stays OK until the check breaches it.
    _alarm_rule(cw, alarm, namespace, "notBreaching")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    cw.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="healthy before the rollout")
    assert _alarm_state(cw, alarm) == "OK", f"the alarm starts {_alarm_state(cw, alarm)!r}"
    alarm_arn = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["AlarmArn"]

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acapp-"), Tags=_LABEL)["Id"]
    env: list[str] = []
    profile: list[str] = []
    version: list[int] = []
    numbers: list[int] = []
    ctx.on_cleanup(_teardown(lambda: _remove_app(ac, app, env, profile, version),
                             "ResourceNotFoundException"))
    env.append(ac.create_environment(
        ApplicationId=app, Name="canary", Tags=_LABEL,
        Monitors=[{"AlarmArn": alarm_arn, "AlarmRoleArn": role_arn}])["Id"])
    ctx.on_cleanup(lambda: _stop_then_wait(ac, app, env[0], numbers))
    profile.append(ac.create_configuration_profile(
        ApplicationId=app, Name="toggles", LocationUri="hosted", Type="AWS.Freeform",
        Tags=_LABEL)["Id"])
    version.append(ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile[0], Content=b'{"beta":true}',
        ContentType="application/json")["VersionNumber"])

    for attempt in range(4):
        started = ac.start_deployment(
            ApplicationId=app, EnvironmentId=env[0], ConfigurationProfileId=profile[0],
            ConfigurationVersion=str(version[0]), DeploymentStrategyId=_STRATEGY, Tags=_LABEL)
        numbers.append(started["DeploymentNumber"])
        stepped, before, elapsed = _first_step(ac, app, env[0], started["DeploymentNumber"])
        role_pending = any(e.get("Description", "").startswith(_ROLE_NOT_READY)
                           for e in stepped.get("EventLog", []))
        if not role_pending:
            break
        time.sleep(5.0 * (attempt + 1))
    else:
        raise AssertionError("the monitor role never became assumable for the environment")

    carried = (started["DeploymentDurationInMinutes"], started["GrowthFactor"],
               started["GrowthType"], started["FinalBakeTimeInMinutes"])
    assert carried == (20, _GROWTH, "EXPONENTIAL", 10), (
        f"a {_STRATEGY} deployment carries duration, growth, type and bake {carried!r}, "
        f"expected (20, {_GROWTH!r}, 'EXPONENTIAL', 10)"
    )
    assert _GRID == [10.0, 20.0, 40.0, 80.0, 100.0], f"the derived grid is {_GRID!r}"
    assert stepped["PercentageComplete"] == _GRID[0], (
        f"the first step of a 10% exponential rollout reached {stepped['PercentageComplete']!r}"
    )
    assert before and set(before) == {0.0}, (
        f"before its first step the rollout must read 0%; saw {sorted(set(before))!r}"
    )
    # elapsed-bound: one interval of the 20-minute window precedes the rollout's first step.
    assert elapsed >= _STEP_S - 60, (
        f"the first 10% step came {elapsed:.0f}s after the start, before one {_STEP_S:.0f}s interval"
    )

    # Missing data now counts as missing, so the alarm stays in INSUFFICIENT_DATA once evaluated.
    _alarm_rule(cw, alarm, namespace, "missing")
    cw.set_alarm_state(AlarmName=alarm, StateValue="INSUFFICIENT_DATA",
                       StateReason="metric stopped reporting mid-rollout")
    deadline = time.monotonic() + 300
    while True:
        final = ac.get_deployment(
            ApplicationId=app, EnvironmentId=env[0], DeploymentNumber=numbers[-1])
        if final["State"] in _FINISHED:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the rollout with no alarm data is still {final['State']!r} after 300s")
        time.sleep(2.0)
    assert final["State"] == "ROLLED_BACK", (
        f"a rollout whose alarm lost its data at 10% ended {final['State']!r}"
    )
    log = sorted(final["EventLog"], key=lambda e: e["OccurredAt"])
    trail = [(e["EventType"], e.get("TriggeredBy")) for e in log]
    assert ("ROLLBACK_COMPLETED", "CLOUDWATCH_ALARM") in trail, (
        f"the rollback must be attributed to the CloudWatch alarm: {trail!r}"
    )
    assert "DEPLOYMENT_COMPLETED" not in [kind for kind, _ in trail], (
        f"a rolled-back rollout must never log DEPLOYMENT_COMPLETED: {trail!r}"
    )
    assert _alarm_state(cw, alarm) == "INSUFFICIENT_DATA", (
        f"the alarm that rolled the rollout back reads {_alarm_state(cw, alarm)!r}"
    )
    state = ac.get_environment(ApplicationId=app, EnvironmentId=env[0])["State"]
    assert state == "RolledBack", f"the environment reads {state!r} after the rollback"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
