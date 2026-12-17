"""composite-alarm-rule-decides-deployment-rollback."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "composite-alarm-rule-decides-deployment-rollback"
GROUP = "monitoring"
SERVICES = ["appconfig", "cloudwatch"]

_LABEL = {"sim2real": CHECK}
_LABEL_ROWS = [{"Key": "sim2real", "Value": CHECK}]
_NOT_YET_ASSUMABLE = "Unable to assume environment monitor role"
_APP = re.compile(r"[a-z0-9]{4,7}")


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


def _evaluated(cw, name: str, kind: str, want: str, budget_s: float = 240.0) -> dict:
    """The alarm, once CloudWatch has evaluated it into ``want``."""
    key = "CompositeAlarms" if kind == "CompositeAlarm" else "MetricAlarms"
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        rows = cw.describe_alarms(AlarmNames=[name], AlarmTypes=[kind])[key]
        if len(rows) == 1 and rows[0]["StateValue"] == want:
            return rows[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"the {kind} did not reach {want!r}: {rows!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _rolled_back_by(dep: dict):
    """(TriggeredBy, Description) of the ROLLBACK_COMPLETED event, or None without one."""
    found = [e for e in dep["EventLog"] if e["EventType"] == "ROLLBACK_COMPLETED"]
    return (found[0].get("TriggeredBy"), found[0].get("Description")) if found else None


def _deploy_all(ac, app: str, envs: list, profile: str, strategy: str,
                budget_s: float = 480.0) -> dict:
    """Deploy version 1 to each environment and return the finished deployments.

    An environment rolled back only because its new monitor role was not assumable yet is retried.
    """
    result: dict = {}
    waiting = list(envs)
    for attempt in range(6):
        live = {env: ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, ConfigurationProfileId=profile,
            ConfigurationVersion="1", DeploymentStrategyId=strategy, Tags=_LABEL,
        )["DeploymentNumber"] for env in waiting}
        over: dict = {}
        deadline = time.monotonic() + budget_s
        pause = 2.0
        while len(over) < len(live):
            for env, number in live.items():
                if env not in over:
                    dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env,
                                            DeploymentNumber=number)
                    if dep["State"] in ("COMPLETE", "ROLLED_BACK"):
                        over[env] = dep
            if len(over) == len(live):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(live) - len(over)} deployment(s) never ended")
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
        waiting = []
        for env, dep in over.items():
            why = _rolled_back_by(dep)
            if why and (why[1] or "").startswith(_NOT_YET_ASSUMABLE):
                waiting.append(env)
            else:
                result[env] = dep
        if not waiting:
            return result
        time.sleep(5.0 * (attempt + 1))
    raise AssertionError(f"{len(waiting)} environment(s) never got an assumable monitor role")


@tags("axis:happy-path", "cap:c4", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """A composite alarm monitor rolls a deployment back when its rule evaluates ALARM: over one OK
    and one ALARM child, an OR rule rolls back naming the composite and an AND rule completes.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Create_Composite_Alarm.html
    """
    ac = ctx.client("appconfig")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")

    # With no datapoints, notBreaching settles OK and breaching settles ALARM.
    children = {}
    for state, missing in (("OK", "notBreaching"), ("ALARM", "breaching")):
        name = ctx.unique_name(f"sim2real-xsvc-acrule-{state.lower()}-")
        cw.put_metric_alarm(
            AlarmName=name, Namespace="Sim2Real/AppConfigCompositeRule", MetricName="Latency",
            Statistic="Average", Period=60, EvaluationPeriods=1, Threshold=500.0,
            ComparisonOperator="GreaterThanThreshold", TreatMissingData=missing,
            ActionsEnabled=True, Tags=_LABEL_ROWS)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]),
                                 "ResourceNotFound"))
        _evaluated(cw, name, "MetricAlarm", state)
        children[state] = name

    rules = {"any": f'ALARM("{children["OK"]}") OR ALARM("{children["ALARM"]}")',
             "all": f'ALARM("{children["OK"]}") AND ALARM("{children["ALARM"]}")'}
    expect = {"any": "ALARM", "all": "OK"}
    composites = {}
    for kind, rule in rules.items():
        name = ctx.unique_name(f"sim2real-xsvc-acrule-{kind}-")
        cw.put_composite_alarm(AlarmName=name, AlarmRule=rule, ActionsEnabled=True,
                               Tags=_LABEL_ROWS)
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]),
                                 "ResourceNotFound"))
        row = _evaluated(cw, name, "CompositeAlarm", expect[kind])
        assert row["AlarmRule"] == rule, f"the {kind} composite stores rule {row['AlarmRule']!r}"
        assert re.fullmatch(
            rf"arn:[^:]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(name)}",
            row["AlarmArn"]), f"the {kind} composite ARN reads {row['AlarmArn']!r}"
        composites[kind] = (name, row["AlarmArn"])

    role = ctx.unique_name("sim2real-xsvc-acrule-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=_LABEL_ROWS,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"the role ARN reads {role_arn!r}")
    iam.put_role_policy(RoleName=role, PolicyName="watch", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "*"}]}))

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acrule-app-"),
                                Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    assert _APP.fullmatch(app), f"the application id reads {app!r}"
    envs = {}
    for kind, (_, arn) in composites.items():
        env = ac.create_environment(
            ApplicationId=app, Name=f"rule-{kind}", Tags=_LABEL,
            Monitors=[{"AlarmArn": arn, "AlarmRoleArn": role_arn}])["Id"]
        ctx.on_cleanup(_teardown(
            lambda e=env: ac.delete_environment(ApplicationId=app, EnvironmentId=e),
            "ResourceNotFoundException"))
        assert _APP.fullmatch(env), f"the {kind} environment id reads {env!r}"
        envs[kind] = env
    assert envs["any"] != envs["all"], f"both environments share the id {envs['any']!r}"
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="routing", LocationUri="hosted", Type="AWS.Freeform",
        Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile),
        "ResourceNotFoundException"))
    assert _APP.fullmatch(profile), f"the configuration profile id reads {profile!r}"
    made = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=b"weight: 70\n",
        ContentType="application/x-yaml")["VersionNumber"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=1),
        "ResourceNotFoundException"))
    assert made == 1, f"the hosted version is numbered {made!r}"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acrule-st-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100.0, FinalBakeTimeInMinutes=1, ReplicateTo="NONE", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _APP.fullmatch(strategy), f"the deployment strategy id reads {strategy!r}"

    done = _deploy_all(ac, app, [envs["any"], envs["all"]], profile, strategy)
    either, both = done[envs["any"]], done[envs["all"]]
    assert either["State"] == "ROLLED_BACK", (
        f"the OR composite in ALARM let the deployment end {either['State']!r}")
    assert _rolled_back_by(either) == (
        "CLOUDWATCH_ALARM",
        f"The following CloudWatch monitors are in alarm: [{composites['any'][1]}]"), (
        f"the OR composite rollback reads {_rolled_back_by(either)!r}")
    assert (both["State"], _rolled_back_by(both)) == ("COMPLETE", None), (
        f"the AND composite left OK by its rule ended {both['State']!r}, rollback "
        f"{_rolled_back_by(both)!r}")
    assert both["PercentageComplete"] == 100.0, (
        f"the completed deployment reports {both['PercentageComplete']!r}%")
    states = {k: ac.get_environment(ApplicationId=app, EnvironmentId=e)["State"]
              for k, e in envs.items()}
    assert states == {"any": "RolledBack", "all": "ReadyForDeployment"}, (
        f"the environments read {states!r}")
    after = {k: cw.describe_alarms(AlarmNames=[n], AlarmTypes=["CompositeAlarm"])[
        "CompositeAlarms"][0]["StateValue"] for k, (n, _) in composites.items()}
    assert after == expect, f"the composites read {after!r} after the deployments"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
