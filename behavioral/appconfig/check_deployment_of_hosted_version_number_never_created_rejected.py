"""deployment-of-hosted-version-number-never-created-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-of-hosted-version-number-never-created-rejected"
GROUP = "deployments"
SERVICES = ["appconfig"]

_TAG = {"sim2real": CHECK}
_ID = r"[a-z0-9]{4,7}"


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


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the deployment was expected to be refused but started: {answer!r}")


def _until_complete(ac, app_id: str, env_id: str, number: int, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if got["State"] == "COMPLETE":
            return got
        if got["State"] in ("ROLLED_BACK", "REVERTED"):
            raise AssertionError(f"deployment {number} ended {got['State']!r} instead of COMPLETE")
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {got['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment of a hosted version number the profile never minted is refused and records
    no deployment, while the same call naming the minted version deploys it to completion.
    """
    ac = ctx.client("appconfig")
    left = ctx.time_left()
    budget = 180.0 if left is None else max(5.0, min(180.0, left - 60))

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-dnv-app-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID, app_id), f"CreateApplication returned an id of unexpected form: {app_id!r}"
    env_id = ac.create_environment(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-dnv-env-"), Tags=_TAG
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID, env_id), f"CreateEnvironment returned an id of unexpected form: {env_id!r}"
    profile_name = ctx.unique_name("sim2real-dnv-cp-")
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=profile_name, LocationUri="hosted", Tags=_TAG
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, profile_id), (
        f"CreateConfigurationProfile returned an id of unexpected form: {profile_id!r}"
    )
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-dnv-ds-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, GrowthType="LINEAR", ReplicateTo="NONE",
        Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID, strategy_id), (
        f"CreateDeploymentStrategy returned an id of unexpected form: {strategy_id!r}"
    )
    minted = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id,
        Content=b'{"theme": "dusk"}', ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=minted),
        "ResourceNotFoundException"))
    assert minted == 1, f"the first hosted version of a new profile was numbered {minted!r}"

    absent = minted + 1
    code, message = _refusal(lambda: ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, ConfigurationProfileId=profile_id,
        ConfigurationVersion=str(absent), DeploymentStrategyId=strategy_id, Tags=_TAG,
    ))
    assert code == "ResourceNotFoundException", f"deploying version {absent} gave {code!r}"
    assert message == f"Could not find configuration {profile_name} with version number {absent}", (
        f"deploying version {absent} said {message!r}"
    )

    started = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, ConfigurationProfileId=profile_id,
        ConfigurationVersion=str(minted), DeploymentStrategyId=strategy_id, Tags=_TAG,
    )
    done = _until_complete(ac, app_id, env_id, started["DeploymentNumber"], budget)
    assert done["ConfigurationVersion"] == str(minted), (
        f"the completed deployment carries version {done['ConfigurationVersion']!r}, not {minted}"
    )

    deployments = [
        item for page in ac.get_paginator("list_deployments").paginate(
            ApplicationId=app_id, EnvironmentId=env_id)
        for item in page["Items"]
    ]
    summary = [(d["DeploymentNumber"], d["ConfigurationVersion"], d["State"]) for d in deployments]
    assert summary == [(started["DeploymentNumber"], str(minted), "COMPLETE")], (
        f"the environment's deployments are {summary!r}; the refused one must leave no record"
    )
    env = ac.get_environment(ApplicationId=app_id, EnvironmentId=env_id)
    assert env["State"] == "ReadyForDeployment", f"the environment ended in state {env['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
