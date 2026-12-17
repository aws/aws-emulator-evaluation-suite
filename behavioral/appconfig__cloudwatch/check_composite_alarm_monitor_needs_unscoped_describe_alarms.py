"""composite-alarm-monitor-needs-unscoped-describe-alarms."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "composite-alarm-monitor-needs-unscoped-describe-alarms"
GROUP = "monitoring"
SERVICES = ["appconfig", "cloudwatch"]

_MARK = {"sim2real": CHECK}
_MARK_LIST = [{"Key": "sim2real", "Value": CHECK}]
_NAMESPACE = "Sim2Real/AppConfigMonitorScope"
_ASSUME_PENDING = "Unable to assume environment monitor role"
_MISSING = "The following CloudWatch monitors do not exist: "
_FINISHED = ("COMPLETE", "ROLLED_BACK")
_APP_ID = re.compile(r"[a-z0-9]{4,7}")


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


def _grant(iam, role: str, resource) -> None:
    """Make DescribeAlarms on ``resource`` the role's only permission."""
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": resource}]}
    iam.put_role_policy(RoleName=role, PolicyName="alarm-read", PolicyDocument=json.dumps(policy))


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _alarm(cw, name: str, kind: str) -> dict:
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=[kind])
    rows = found["CompositeAlarms" if kind == "CompositeAlarm" else "MetricAlarms"]
    assert len(rows) == 1, f"DescribeAlarms returned {len(rows)} {kind} rows for one alarm name"
    return rows[0]


def _settled_alarm(cw, name: str, kind: str, want: str, budget_s: float = 240.0) -> dict:
    """Poll the alarm until CloudWatch has evaluated it into ``want``; return it."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        row = _alarm(cw, name, kind)
        if row["StateValue"] == want:
            return row
        if time.monotonic() > deadline:
            raise AssertionError(f"the {kind} stayed {row['StateValue']!r}, wanted {want!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _rollback(dep: dict):
    """(TriggeredBy, Description) of the deployment's ROLLBACK_COMPLETED event, or None."""
    rows = [e for e in dep["EventLog"] if e["EventType"] == "ROLLBACK_COMPLETED"]
    return (rows[0].get("TriggeredBy"), rows[0].get("Description")) if rows else None


def _deploy(ac, app: str, envs: list, profile: str, strategy: str, retry_on: tuple,
            budget_s: float = 480.0) -> dict:
    """Deploy version 1 to each environment and return each finished deployment.

    A rollback whose description starts with one of ``retry_on`` is IAM propagation of the
    monitor role, so that environment is deployed again, a bounded number of times.
    """
    finished: dict = {}
    pending = list(envs)
    for attempt in range(6):
        numbers = {env: ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, ConfigurationProfileId=profile,
            ConfigurationVersion="1", DeploymentStrategyId=strategy, Tags=_MARK,
        )["DeploymentNumber"] for env in pending}
        deadline = time.monotonic() + budget_s
        pause = 2.0
        result: dict = {}
        while len(result) < len(numbers):
            for env, number in numbers.items():
                if env not in result:
                    dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env,
                                            DeploymentNumber=number)
                    if dep["State"] in _FINISHED:
                        result[env] = dep
            if len(result) == len(numbers):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(numbers) - len(result)} deployment(s) never finished")
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
        pending = []
        for env, dep in result.items():
            why = _rollback(dep)
            if why and (why[1] or "").startswith(retry_on):
                pending.append(env)
            else:
                finished[env] = dep
        if not pending:
            return finished
        time.sleep(5.0 * (attempt + 1))
    raise AssertionError(f"{len(pending)} deployment(s) kept rolling back on role propagation")


@tags("axis:rejection", "cap:c4", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A composite alarm monitor is read only with DescribeAlarms allowed on '*': scoped to its ARN,
    AppConfig rolls back reporting the monitor missing while the same role reads a metric alarm.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/setting-up-appconfig.html
    """
    ac = ctx.client("appconfig")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")

    # A metric with no data: notBreaching evaluates OK, breaching evaluates ALARM.
    metric = {}
    for mode, missing in (("calm", "notBreaching"), ("hot", "breaching")):
        name = ctx.unique_name(f"sim2real-xsvc-acm-{mode}-")
        cw.put_metric_alarm(
            AlarmName=name, Namespace=_NAMESPACE, MetricName=f"Signal-{mode}", Statistic="Sum",
            Period=60, EvaluationPeriods=1, Threshold=0.0,
            ComparisonOperator="GreaterThanThreshold", TreatMissingData=missing,
            ActionsEnabled=True, Tags=_MARK_LIST)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]),
                                 "ResourceNotFound"))
        metric[mode] = name
    composite = ctx.unique_name("sim2real-xsvc-acc-")
    cw.put_composite_alarm(AlarmName=composite, AlarmRule=f'ALARM("{metric["calm"]}")',
                           ActionsEnabled=True, Tags=_MARK_LIST)
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[composite]),
                             "ResourceNotFound"))

    calm = _settled_alarm(cw, metric["calm"], "MetricAlarm", "OK")
    hot = _settled_alarm(cw, metric["hot"], "MetricAlarm", "ALARM")
    combined = _settled_alarm(cw, composite, "CompositeAlarm", "OK")
    for row, name in ((calm, metric["calm"]), (hot, metric["hot"]), (combined, composite)):
        shape = rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(name)}"
        assert re.fullmatch(shape, row["AlarmArn"]), f"an AlarmArn reads {row['AlarmArn']!r}"
    composite_arn, hot_arn = combined["AlarmArn"], hot["AlarmArn"]
    every_arn = sorted([calm["AlarmArn"], hot_arn, composite_arn])

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    roles = {}
    for mode, resource in (("open", "*"), ("scoped", every_arn)):
        name = ctx.unique_name(f"sim2real-xsvc-acr-{mode}-")
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                              Tags=_MARK_LIST)["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
        assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
            f"the {mode} role ARN reads {arn!r}")
        _grant(iam, name, resource)
        roles[mode] = (name, arn)

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acapp-"), Tags=_MARK)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    assert _APP_ID.fullmatch(app), f"the application id reads {app!r}"
    wiring = {"open": (composite_arn, "open"), "scoped": (composite_arn, "scoped"),
              "metric": (hot_arn, "scoped")}
    envs = {}
    for label, (alarm_arn, role_mode) in wiring.items():
        env = ac.create_environment(
            ApplicationId=app, Name=f"watch-{label}", Tags=_MARK,
            Monitors=[{"AlarmArn": alarm_arn, "AlarmRoleArn": roles[role_mode][1]}])["Id"]
        ctx.on_cleanup(_teardown(
            lambda e=env: ac.delete_environment(ApplicationId=app, EnvironmentId=e),
            "ResourceNotFoundException"))
        assert _APP_ID.fullmatch(env), f"the {label} environment id reads {env!r}"
        envs[label] = env
    assert len(set(envs.values())) == len(envs), f"the environment ids repeat: {envs!r}"
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="settings", LocationUri="hosted", Type="AWS.Freeform",
        Tags=_MARK)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile),
        "ResourceNotFoundException"))
    assert _APP_ID.fullmatch(profile), f"the configuration profile id reads {profile!r}"
    version = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=b'{"tier": "gold"}',
        ContentType="application/json")["VersionNumber"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=1),
        "ResourceNotFoundException"))
    assert version == 1, f"the first hosted version is numbered {version!r}"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acst-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100.0, FinalBakeTimeInMinutes=1, ReplicateTo="NONE", Tags=_MARK)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _APP_ID.fullmatch(strategy), f"the deployment strategy id reads {strategy!r}"

    done = _deploy(ac, app, list(envs.values()), profile, strategy, (_ASSUME_PENDING,))
    opened, scoped, metered = done[envs["open"]], done[envs["scoped"]], done[envs["metric"]]
    assert (opened["State"], _rollback(opened)) == ("COMPLETE", None), (
        f"the composite monitor read through DescribeAlarms on '*' ended {opened['State']!r} "
        f"with rollback {_rollback(opened)!r}; its alarm is OK, so the deployment must complete")
    assert scoped["State"] == "ROLLED_BACK", (
        f"the composite monitor read through a scoped DescribeAlarms ended {scoped['State']!r}, "
        f"expected ROLLED_BACK")
    assert _rollback(scoped) == ("APPCONFIG", f"{_MISSING}[{composite_arn}]"), (
        f"the scoped composite rollback reads {_rollback(scoped)!r}")
    assert "DEPLOYMENT_COMPLETED" not in [e["EventType"] for e in scoped["EventLog"]], (
        f"the scoped composite deployment logged {[e['EventType'] for e in scoped['EventLog']]!r}")
    assert (metered["State"], _rollback(metered)) == (
        "ROLLED_BACK", ("CLOUDWATCH_ALARM", f"The following CloudWatch monitors are in alarm: "
                                            f"[{hot_arn}]")), (
        f"the scoped role watching a metric alarm in ALARM ended {metered['State']!r} with "
        f"rollback {_rollback(metered)!r}")

    states = {label: ac.get_environment(ApplicationId=app, EnvironmentId=env)["State"]
              for label, env in envs.items()}
    assert states == {"open": "ReadyForDeployment", "scoped": "RolledBack",
                      "metric": "RolledBack"}, f"the environments read {states!r}"
    assert _alarm(cw, composite, "CompositeAlarm")["StateValue"] == "OK", (
        "the composite alarm left OK while the scoped deployment rolled back")

    # Widening the same role to '*' is the only change; the redeploy then completes.
    _grant(iam, roles["scoped"][0], "*")
    healed = _deploy(ac, app, [envs["scoped"]], profile, strategy,
                     (_ASSUME_PENDING, _MISSING))[envs["scoped"]]
    assert (healed["State"], _rollback(healed)) == ("COMPLETE", None), (
        f"after widening DescribeAlarms to '*' the composite deployment ended "
        f"{healed['State']!r} with rollback {_rollback(healed)!r}")
    final = ac.get_environment(ApplicationId=app, EnvironmentId=envs["scoped"])["State"]
    assert final == "ReadyForDeployment", f"the widened environment reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
