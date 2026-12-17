"""deleted-monitor-alarm-deployment-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-monitor-alarm-deployment-rejected"
GROUP = "monitoring"
SERVICES = ["appconfig", "cloudwatch"]

_TAG = {"sim2real": CHECK}
_TAG_ROWS = [{"Key": "sim2real", "Value": CHECK}]
_ROLE_LAG = "Unable to assume environment monitor role"
_ID = re.compile(r"[a-z0-9]{4,7}")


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


def _put_quiet_alarm(cw, name: str) -> None:
    """An alarm on a metric that never reports, evaluated OK because missing data is not breaching."""
    cw.put_metric_alarm(
        AlarmName=name, Namespace="Sim2Real/AppConfigDeletedMonitor", MetricName="Faults",
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="notBreaching",
        ActionsEnabled=True, Tags=_TAG_ROWS)


def _ok_alarm(cw, name: str, budget_s: float = 240.0) -> str:
    """Poll until the alarm evaluates OK; return its ARN."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        rows = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
        if rows and rows[0]["StateValue"] == "OK":
            return rows[0]["AlarmArn"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the alarm never evaluated OK: {rows!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _alarm_gone(cw, name: str, budget_s: float = 120.0) -> None:
    """Poll until the deleted alarm no longer describes."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        left = cw.describe_alarms(AlarmNames=[name])
        if (left["MetricAlarms"], left["CompositeAlarms"]) == ([], []):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted alarm still describes: {left!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _last_rollback(dep: dict):
    """(TriggeredBy, Description) of the newest ROLLBACK_COMPLETED event, else None."""
    newest = sorted(dep["EventLog"], key=lambda e: e["OccurredAt"], reverse=True)
    hits = [e for e in newest if e["EventType"] == "ROLLBACK_COMPLETED"]
    return (hits[0].get("TriggeredBy"), hits[0].get("Description")) if hits else None


def _run_deployments(ac, app: str, targets: list, profile: str, strategy: str,
                     budget_s: float = 480.0) -> dict:
    """Deploy version 1 to every target environment; return each one once it has finished.

    A rollback caused by the new monitor role not being assumable yet is deployed again.
    """
    out: dict = {}
    todo = list(targets)
    for attempt in range(6):
        started = {env: ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, ConfigurationProfileId=profile,
            ConfigurationVersion="1", DeploymentStrategyId=strategy, Tags=_TAG,
        )["DeploymentNumber"] for env in todo}
        ended: dict = {}
        deadline = time.monotonic() + budget_s
        pause = 2.0
        while True:
            for env, number in started.items():
                if env in ended:
                    continue
                dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env,
                                        DeploymentNumber=number)
                if dep["State"] in ("COMPLETE", "ROLLED_BACK"):
                    ended[env] = dep
            if len(ended) == len(started):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(started) - len(ended)} deployment(s) did not finish")
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
        todo = [env for env, dep in ended.items()
                if ((_last_rollback(dep) or ("", ""))[1] or "").startswith(_ROLE_LAG)]
        out.update({env: dep for env, dep in ended.items() if env not in todo})
        if not todo:
            return out
        time.sleep(5.0 * (attempt + 1))
    raise AssertionError(f"the monitor role was still not assumable for {len(todo)} environment(s)")


@tags("axis:rejection", "cap:c4", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A deployment to an environment whose monitor alarm was deleted rolls back naming the missing
    alarm, while a twin watching a live alarm completes; recreating the alarm lets it deploy.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-environment.html
    """
    ac = ctx.client("appconfig")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")

    names = {k: ctx.unique_name(f"sim2real-xsvc-acdm-{k}-") for k in ("live", "gone")}
    arns = {}
    for kind, name in names.items():
        _put_quiet_alarm(cw, name)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]),
                                 "ResourceNotFound"))
        arns[kind] = _ok_alarm(cw, name)
        assert re.fullmatch(
            rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(name)}",
            arns[kind]), f"the {kind} AlarmArn reads {arns[kind]!r}"

    role = ctx.unique_name("sim2real-xsvc-acdm-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=_TAG_ROWS,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"the role ARN reads {role_arn!r}")
    iam.put_role_policy(RoleName=role, PolicyName="read-alarms", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "*"}]}))

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acdm-app-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(app), f"the application id reads {app!r}"
    envs = {}
    for kind in ("live", "gone"):
        env = ac.create_environment(
            ApplicationId=app, Name=f"env-{kind}", Tags=_TAG,
            Monitors=[{"AlarmArn": arns[kind], "AlarmRoleArn": role_arn}])["Id"]
        ctx.on_cleanup(_teardown(
            lambda e=env: ac.delete_environment(ApplicationId=app, EnvironmentId=e),
            "ResourceNotFoundException"))
        assert _ID.fullmatch(env), f"the {kind} environment id reads {env!r}"
        envs[kind] = env
    assert envs["live"] != envs["gone"], f"both environments share the id {envs['live']!r}"
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="limits", LocationUri="hosted", Type="AWS.Freeform",
        Tags=_TAG)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(profile), f"the configuration profile id reads {profile!r}"
    number = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=b"max_connections=40",
        ContentType="text/plain")["VersionNumber"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=1),
        "ResourceNotFoundException"))
    assert number == 1, f"the hosted version is numbered {number!r}"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acdm-st-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100.0, FinalBakeTimeInMinutes=1, ReplicateTo="NONE", Tags=_TAG)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(strategy), f"the deployment strategy id reads {strategy!r}"

    cw.delete_alarms(AlarmNames=[names["gone"]])
    _alarm_gone(cw, names["gone"])
    stored = ac.get_environment(ApplicationId=app, EnvironmentId=envs["gone"])["Monitors"]
    assert stored == [{"AlarmArn": arns["gone"], "AlarmRoleArn": role_arn}], (
        f"the environment's monitors changed when the alarm was deleted: {stored!r}")

    ended = _run_deployments(ac, app, [envs["live"], envs["gone"]], profile, strategy)
    live, gone = ended[envs["live"]], ended[envs["gone"]]
    assert (live["State"], _last_rollback(live)) == ("COMPLETE", None), (
        f"the twin watching a live OK alarm ended {live['State']!r}, rollback "
        f"{_last_rollback(live)!r}")
    assert gone["State"] == "ROLLED_BACK", (
        f"the deployment watched by a deleted alarm ended {gone['State']!r}")
    assert _last_rollback(gone) == (
        "APPCONFIG", f"The following CloudWatch monitors do not exist: [{arns['gone']}]"), (
        f"the deleted-alarm rollback reads {_last_rollback(gone)!r}")
    kinds = [e["EventType"] for e in gone["EventLog"]]
    assert "DEPLOYMENT_COMPLETED" not in kinds, f"the rolled-back deployment logged {kinds!r}"
    states = {k: ac.get_environment(ApplicationId=app, EnvironmentId=e)["State"]
              for k, e in envs.items()}
    assert states == {"live": "ReadyForDeployment", "gone": "RolledBack"}, (
        f"the environments read {states!r}")

    # Recreating an alarm under the same name restores the exact monitored ARN.
    _put_quiet_alarm(cw, names["gone"])
    reborn = _ok_alarm(cw, names["gone"])
    assert reborn == arns["gone"], f"the recreated alarm's ARN reads {reborn!r}"
    again = _run_deployments(ac, app, [envs["gone"]], profile, strategy)[envs["gone"]]
    assert (again["State"], _last_rollback(again)) == ("COMPLETE", None), (
        f"after the alarm was recreated the deployment ended {again['State']!r}, rollback "
        f"{_last_rollback(again)!r}")
    final = ac.get_environment(ApplicationId=app, EnvironmentId=envs["gone"])["State"]
    assert final == "ReadyForDeployment", f"the restored environment reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
