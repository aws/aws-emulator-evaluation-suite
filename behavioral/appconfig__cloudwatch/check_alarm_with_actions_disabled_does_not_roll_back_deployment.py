"""alarm-with-actions-disabled-does-not-roll-back-deployment."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-with-actions-disabled-does-not-roll-back-deployment"
GROUP = "deployment"
SERVICES = ["appconfig", "cloudwatch"]

_LABEL = {"sim2real": "appconfig-muted-monitor"}
_LABEL_LIST = [{"Key": k, "Value": v} for k, v in _LABEL.items()]
_FINISHED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_ROLE_NOT_READY = "Unable to assume environment monitor role: "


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


def _settle(ac, app: str, env: str, number: int, budget_s: float = 420.0) -> dict:
    """GetDeployment polled until the deployment has finished; raises if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        if dep["State"] in _FINISHED:
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s}s")
        time.sleep(2.0)


def _events(dep: dict) -> list[tuple[str, str]]:
    """(EventType, TriggeredBy) of a deployment's event log, oldest first."""
    log = sorted(dep.get("EventLog", []), key=lambda e: e["OccurredAt"])
    return [(e["EventType"], e.get("TriggeredBy", "")) for e in log]


def _role_not_ready(dep: dict) -> bool:
    """Whether a rollback came from the monitor role not being assumable yet."""
    return dep["State"] == "ROLLED_BACK" and any(
        e.get("Description", "").startswith(_ROLE_NOT_READY) for e in dep.get("EventLog", [])
    )


def _deploy(ac, app: str, env: str, profile: str, version: int, strategy: str) -> dict:
    """Start a deployment and return it finished, restarting only while the new role propagates."""
    for attempt in range(4):
        number = ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, ConfigurationProfileId=profile,
            ConfigurationVersion=str(version), DeploymentStrategyId=strategy, Tags=_LABEL,
        )["DeploymentNumber"]
        dep = _settle(ac, app, env, number)
        if not _role_not_ready(dep):
            return dep
        time.sleep(5.0 * (attempt + 1))
    raise AssertionError(f"the monitor role never became assumable for environment {env!r}")


def _alarm(cw, name: str) -> dict:
    return cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"][0]


def _remove_app(ac, app: str, envs: list[str], profile: list[str], versions: list[int]) -> None:
    """Delete the hosted versions, profile and environments, then the application."""
    gone = ("ResourceNotFoundException",)
    for number in versions:
        _teardown(lambda n=number: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile[0], VersionNumber=n), *gone)()
    if profile:
        _teardown(lambda: ac.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=profile[0],
            DeletionProtectionCheck="BYPASS"), *gone)()
    for env in envs:
        _teardown(lambda e=env: ac.delete_environment(
            ApplicationId=app, EnvironmentId=e, DeletionProtectionCheck="BYPASS"), *gone)()
    _teardown(lambda: ac.delete_application(ApplicationId=app), *gone)()


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/appconfig/latest/userguide/monitoring-deployments.html
@tags("axis:negative-delivery", "cap:c4", "concern:metrics",
      "plane:control", "timing:real-time")
def run(ctx) -> None:
    """A deployment watched by an alarm in ALARM whose actions are disabled completes; the same
    alarm rolls a deployment back once its actions are enabled again.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/monitoring-deployments.html
    """
    ac = ctx.client("appconfig")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-xsvc-acmute-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_LABEL_LIST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="read-alarms", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="read-alarms"), "NoSuchEntity"))

    namespace = ctx.unique_name("sim2real-xsvc-ns-")
    names = {kind: ctx.unique_name(f"sim2real-xsvc-{kind}-") for kind in ("armed", "muted")}
    for kind, name in names.items():
        # Missing data counts as breaching, so each alarm stays in ALARM once evaluated.
        cw.put_metric_alarm(
            AlarmName=name, Namespace=namespace, MetricName="Faults", Statistic="Sum",
            Period=60, EvaluationPeriods=1, Threshold=1.0,
            ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="breaching",
            ActionsEnabled=True, Tags=_LABEL_LIST)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]),
                                 "ResourceNotFound"))
        cw.set_alarm_state(AlarmName=name, StateValue="ALARM", StateReason="breach for a rollout")
    cw.disable_alarm_actions(AlarmNames=[names["muted"]])
    armed, muted = _alarm(cw, names["armed"]), _alarm(cw, names["muted"])
    assert (armed["ActionsEnabled"], muted["ActionsEnabled"]) == (True, False), (
        f"ActionsEnabled read back as {(armed['ActionsEnabled'], muted['ActionsEnabled'])!r}, "
        f"expected (True, False) after DisableAlarmActions on one alarm"
    )
    assert (armed["StateValue"], muted["StateValue"]) == ("ALARM", "ALARM"), (
        f"both alarms must be in ALARM; got {(armed['StateValue'], muted['StateValue'])!r}"
    )

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acapp-"), Tags=_LABEL)["Id"]
    envs: list[str] = []
    profile: list[str] = []
    versions: list[int] = []
    ctx.on_cleanup(_teardown(lambda: _remove_app(ac, app, envs, profile, versions),
                             "ResourceNotFoundException"))
    for kind in ("armed", "muted"):
        envs.append(ac.create_environment(
            ApplicationId=app, Name=f"env-{kind}", Tags=_LABEL,
            Monitors=[{"AlarmArn": _alarm(cw, names[kind])["AlarmArn"],
                       "AlarmRoleArn": role_arn}])["Id"])
    armed_env, muted_env = envs
    profile.append(ac.create_configuration_profile(
        ApplicationId=app, Name="settings", LocationUri="hosted", Type="AWS.Freeform",
        Tags=_LABEL)["Id"])
    for body in (b'{"mode":"first"}', b'{"mode":"second"}'):
        versions.append(ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile[0], Content=body,
            ContentType="application/json")["VersionNumber"])
    assert versions == [1, 2], f"hosted versions were numbered {versions!r}, expected [1, 2]"

    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acds-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100.0, FinalBakeTimeInMinutes=1, ReplicateTo="NONE", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(
        DeploymentStrategyId=strategy), "ResourceNotFoundException"))

    rolled = _deploy(ac, app, armed_env, profile[0], 1, strategy)
    assert rolled["State"] == "ROLLED_BACK", (
        f"a deployment watched by an alarm in ALARM with actions enabled ended {rolled['State']!r}"
    )
    assert ("ROLLBACK_COMPLETED", "CLOUDWATCH_ALARM") in _events(rolled), (
        f"the armed rollback must be triggered by the alarm; event log {_events(rolled)!r}"
    )

    shipped = _deploy(ac, app, muted_env, profile[0], 1, strategy)
    assert shipped["State"] == "COMPLETE", (
        f"a deployment watched only by an alarm whose actions are disabled ended "
        f"{shipped['State']!r}; event log {_events(shipped)!r}"
    )
    kinds = [kind for kind, _ in _events(shipped)]
    assert "DEPLOYMENT_COMPLETED" in kinds and not any(k.startswith("ROLLBACK") for k in kinds), (
        f"the muted-alarm deployment's event log must complete with no rollback: {kinds!r}"
    )
    assert shipped["PercentageComplete"] == 100.0, (
        f"the completed deployment reports PercentageComplete {shipped['PercentageComplete']!r}"
    )
    still = _alarm(cw, names["muted"])
    assert (still["StateValue"], still["ActionsEnabled"]) == ("ALARM", False), (
        f"the muted alarm must have stayed in ALARM with actions disabled; got "
        f"{(still['StateValue'], still['ActionsEnabled'])!r}"
    )
    states = {e: ac.get_environment(ApplicationId=app, EnvironmentId=e)["State"] for e in envs}
    assert (states[armed_env], states[muted_env]) == ("RolledBack", "ReadyForDeployment"), (
        f"environment states after the two deployments: {states!r}"
    )

    cw.enable_alarm_actions(AlarmNames=[names["muted"]])
    assert _alarm(cw, names["muted"])["ActionsEnabled"] is True, (
        "EnableAlarmActions did not turn the alarm's actions back on"
    )
    restored = _deploy(ac, app, muted_env, profile[0], 2, strategy)
    assert restored["State"] == "ROLLED_BACK", (
        f"with actions enabled again the same alarm must roll the next deployment back; it ended "
        f"{restored['State']!r}"
    )
    assert ("ROLLBACK_COMPLETED", "CLOUDWATCH_ALARM") in _events(restored), (
        f"the restored alarm's rollback must be triggered by the alarm: {_events(restored)!r}"
    )
    assert ac.get_environment(ApplicationId=app, EnvironmentId=muted_env)["State"] == "RolledBack", (
        "the environment must report RolledBack after the re-armed alarm rolled it back"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
