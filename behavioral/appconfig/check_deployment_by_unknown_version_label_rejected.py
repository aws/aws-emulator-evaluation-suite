"""deployment-by-unknown-version-label-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-by-unknown-version-label-rejected"
GROUP = "deployment"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "deploy-unknown-label"}
_ID = r"[a-z0-9]{4,7}"
_PROFILE_NAME = "release-train"


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn):
    """(code, message, status) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _deployments(ac, app_id, env_id):
    pages = ac.get_paginator("list_deployments").paginate(ApplicationId=app_id, EnvironmentId=env_id)
    return [(d["DeploymentNumber"], d["ConfigurationVersion"], d["State"])
            for page in pages for d in page["Items"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment naming a version label no hosted version carries is refused with
    ResourceNotFoundException and starts nothing; the profile's real label then deploys as number 1.
    """
    ac = ctx.client("appconfig")
    app = ac.create_application(Name=ctx.unique_name("sim2real-dunk-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, app), f"CreateApplication returned id {app!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_application(ApplicationId=app),
                            "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(ApplicationId=app, Name=_PROFILE_NAME,
                                              LocationUri="hosted", Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, profile), f"CreateConfigurationProfile returned id {profile!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=profile, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    made = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=b'{"carriages": 8}',
        ContentType="application/json", VersionLabel="timetable-spring")
    ctx.on_cleanup(_guarded(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=1),
        "ResourceNotFoundException"))
    assert made["VersionNumber"] == 1, f"the hosted version was numbered {made['VersionNumber']!r}"

    env = ac.create_environment(ApplicationId=app, Name="platform", Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, env), f"CreateEnvironment returned id {env!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_environment(
        ApplicationId=app, EnvironmentId=env, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-dunk-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, GrowthType="LINEAR", ReplicateTo="NONE",
        Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, strategy), f"CreateDeploymentStrategy returned id {strategy!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                            "ResourceNotFoundException"))

    def deploy(version):
        return ac.start_deployment(ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
                                   ConfigurationProfileId=profile, ConfigurationVersion=version)

    got = _refused(lambda: deploy("timetable-autumn"))
    expected = ("ResourceNotFoundException",
                f"Could not find configuration {_PROFILE_NAME} with version label timetable-autumn", 404)
    assert got == expected, f"deploying an unknown label gave {got!r}"
    after_refusal = _deployments(ac, app, env)
    assert after_refusal == [], f"the refused deployment left {after_refusal!r} in ListDeployments"
    env_state = ac.get_environment(ApplicationId=app, EnvironmentId=env)["State"]
    assert env_state == "ReadyForDeployment", f"after the refusal the environment is {env_state!r}"

    # Legal neighbour: the label the version does carry deploys, and takes deployment number 1.
    started = deploy("timetable-spring")
    assert started["DeploymentNumber"] == 1, (
        f"the first accepted deployment was numbered {started['DeploymentNumber']!r}, not 1")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        listed = _deployments(ac, app, env)
        if listed and listed[0][2] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the control deployment had not finished at the deadline: {listed!r}")
        time.sleep(2)
    assert listed == [(1, "1", "COMPLETE")], (
        f"ListDeployments reports {listed!r}, expected deployment 1 of version 1 complete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
