"""deployment-watched-by-a-breaching-alarm-is-withheld-from-its-environment."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-watched-by-a-breaching-alarm-is-withheld-from-its-environment"
GROUP = "deployment-monitoring"
SERVICES = ["appconfig", "cloudwatch"]

_LABEL = {"sim2real": "appconfig-alarm-gate"}
_ALARM_WAIT_S = 300
_DEPLOY_WAIT_S = 420
_ROLE_ATTEMPTS = 3
_FINISHED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_UNKNOWN_PROFILE = "zz9qx7w"
_APPCONFIG_ID = re.compile(r"[a-z0-9]{7}")
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _appconfig_id(value, what: str) -> str:
    """``value`` after asserting it is a 7-character lowercase base36 AppConfig id."""
    assert isinstance(value, str) and _APPCONFIG_ID.fullmatch(value), f"{what} id is {value!r}"
    return value


def _wait_alarm(ctx, cw, name: str, want: str) -> None:
    """Poll the alarm until CloudWatch has evaluated it into ``want``."""
    deadline = time.monotonic() + min(_ALARM_WAIT_S, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        state = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]["StateValue"]
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"alarm stayed {state!r}, never evaluated to {want!r}")
        time.sleep(2)


def _wait_deployment(ctx, ac, app: str, env: str, number: int) -> dict:
    """Poll GetDeployment to a finished state and return the deployment."""
    deadline = time.monotonic() + min(_DEPLOY_WAIT_S, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        if dep["State"] in _FINISHED:
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} at the deadline")
        time.sleep(2)


def _served(acd, app: str, env: str, profile: str) -> bytes:
    """The configuration bytes a fresh appconfigdata session receives."""
    token = acd.start_configuration_session(
        ApplicationIdentifier=app, EnvironmentIdentifier=env,
        ConfigurationProfileIdentifier=profile,
    )["InitialConfigurationToken"]
    return acd.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()


def _remove_application(ac, app: str, envs: list[str], profile_holder: list[str]) -> None:
    """Delete hosted versions, the profile, the environments, then the application."""
    for profile in profile_holder:
        pages = ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app, ConfigurationProfileId=profile)
        for page in pages:
            for item in page["Items"]:
                ac.delete_hosted_configuration_version(
                    ApplicationId=app, ConfigurationProfileId=profile,
                    VersionNumber=item["VersionNumber"])
        ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                        DeletionProtectionCheck="BYPASS")
    for env in envs:
        ac.delete_environment(ApplicationId=app, EnvironmentId=env, DeletionProtectionCheck="BYPASS")
    ac.delete_application(ApplicationId=app)


@tags("axis:negative-delivery", "cap:c4", "concern:metrics",
      "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A hosted version needs an existing profile; a deployment monitored by an alarm CloudWatch holds
    in ALARM is rolled back and never served, while the same version deploys and serves under an
    alarm in OK, and again once the breaching monitor is swapped for the calm one.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-acmon-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-alarms", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "*"}],
    }))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="read-alarms"), "NoSuchEntity"))

    namespace = "Sim2Real/AppConfigGate"
    alarms = {}
    for kind, missing in (("breach", "breaching"), ("calm", "notBreaching")):
        name = ctx.unique_name(f"sim2real-xsvc-ac-{kind}-")
        cw.put_metric_alarm(
            AlarmName=name, Namespace=namespace, MetricName="Errors",
            Dimensions=[{"Name": "Gate", "Value": name}], Statistic="Sum", Period=60,
            EvaluationPeriods=1, Threshold=0.0, ComparisonOperator="GreaterThanThreshold",
            TreatMissingData=missing, Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
        )
        ctx.on_cleanup(_teardown(lambda a=name: cw.delete_alarms(AlarmNames=[a]), "ResourceNotFound"))
        arn = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]["AlarmArn"]
        arn_shape = rf"arn:aws[a-z-]*:cloudwatch:{ctx.region}:{ctx.account}:alarm:{re.escape(name)}"
        assert re.fullmatch(arn_shape, arn), f"the {kind} alarm's AlarmArn is {arn!r}"
        alarms[kind] = arn
        alarms[kind + "_name"] = name
    _wait_alarm(ctx, cw, alarms["breach_name"], "ALARM")
    _wait_alarm(ctx, cw, alarms["calm_name"], "OK")

    app = _appconfig_id(ac.create_application(
        Name=ctx.unique_name("sim2real-xsvc-acapp-"), Tags=_LABEL)["Id"], "the application")
    envs: list[str] = []
    profiles: list[str] = []
    ctx.on_cleanup(_teardown(lambda: _remove_application(ac, app, envs, profiles),
                             "ResourceNotFoundException"))
    for kind in ("breach", "calm"):
        envs.append(_appconfig_id(ac.create_environment(
            ApplicationId=app, Name=f"env-{kind}", Tags=_LABEL,
            Monitors=[{"AlarmArn": alarms[kind], "AlarmRoleArn": role_arn}],
        )["Id"], f"the {kind} environment"))
    guarded, calm = envs
    profiles.append(_appconfig_id(ac.create_configuration_profile(
        ApplicationId=app, Name="flags", LocationUri="hosted", Type="AWS.Freeform", Tags=_LABEL,
    )["Id"], "the configuration profile"))
    profile = profiles[0]

    payload = json.dumps({"gate": ctx.unique_name("v")}).encode()
    code, message = _refusal(lambda: ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=_UNKNOWN_PROFILE, Content=payload,
        ContentType="application/json"))
    assert code == "ResourceNotFoundException" and "could not be found" in message, (
        f"a hosted version for a never-created profile gave {(code, message)!r}"
    )
    version = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=payload,
        ContentType="application/json")["VersionNumber"]
    assert version == 1, f"the first hosted version of the real profile is {version!r}, expected 1"

    strategy = _appconfig_id(ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acds-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100.0, FinalBakeTimeInMinutes=1, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"], "the deployment strategy")
    ctx.on_cleanup(_teardown(lambda s=strategy: ac.delete_deployment_strategy(DeploymentStrategyId=s),
                             "ResourceNotFoundException"))

    def deploy(env: str) -> dict:
        number = ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
            ConfigurationProfileId=profile, ConfigurationVersion=str(version), Tags=_LABEL,
        )["DeploymentNumber"]
        assert isinstance(number, int) and number > 0, f"DeploymentNumber is {number!r}"
        return _wait_deployment(ctx, ac, app, env, number)

    # A monitor role IAM has not propagated yet also rolls back, so the calm environment must
    # complete once before the breaching one is graded.
    passed = deploy(calm)
    for _ in range(_ROLE_ATTEMPTS - 1):
        if passed["State"] == "COMPLETE":
            break
        time.sleep(2)
        passed = deploy(calm)
    blocked = deploy(guarded)
    assert (blocked["State"], passed["State"]) == ("ROLLED_BACK", "COMPLETE"), (
        f"deployments under the ALARM and OK monitors ended {blocked['State']!r} and "
        f"{passed['State']!r}, expected ROLLED_BACK and COMPLETE"
    )
    triggers = {e.get("TriggeredBy") for e in blocked["EventLog"]
                if e.get("EventType") == "ROLLBACK_COMPLETED"}
    assert triggers == {"CLOUDWATCH_ALARM"}, (
        f"rollback triggers {sorted(map(str, triggers))!r}; event log "
        f"{[(e.get('EventType'), e.get('TriggeredBy')) for e in blocked['EventLog']]!r}"
    )

    calm_bytes = _served(acd, app, calm, profile)
    assert calm_bytes == payload, f"the OK-monitored environment serves {calm_bytes!r}"
    withheld = _refusal(lambda: _served(acd, app, guarded, profile))
    assert withheld == ("ResourceNotFoundException", "Deployment not found"), (
        f"a session on the rolled-back environment gave {withheld!r}, expected no deployment"
    )

    ac.update_environment(ApplicationId=app, EnvironmentId=guarded,
                          Monitors=[{"AlarmArn": alarms["calm"], "AlarmRoleArn": role_arn}])
    final = deploy(guarded)
    assert final["State"] == "COMPLETE", (
        f"the same version under the calm monitor ended {final['State']!r}, expected COMPLETE"
    )
    served = _served(acd, app, guarded, profile)
    assert served == payload, f"after the monitor swap the environment serves {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
