"""deleting-the-deployed-hosted-version-after-completion."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-the-deployed-hosted-version-after-completion"
GROUP = "hosted-configuration"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "deployed-version-delete"}
_ID = re.compile(r"[a-z0-9]{4,7}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, status) of the error ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _await_complete(ac, app_id: str, env_id: str, number: int, budget_s: float) -> dict:
    """GetDeployment until the deployment reaches COMPLETE; any other terminal state raises."""
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                DeploymentNumber=number)
        if dep["State"] == "COMPLETE":
            return dep
        if dep["State"] in ("ROLLED_BACK", "REVERTED"):
            raise AssertionError(f"deployment {number} ended {dep['State']!r}, not COMPLETE")
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s}s")
        time.sleep(2)


def _served(acd, app_id: str, env_id: str, profile_id: str) -> tuple:
    """(content, content type) a new configuration session's first poll returns."""
    token = acd.start_configuration_session(
        ApplicationIdentifier=app_id, EnvironmentIdentifier=env_id,
        ConfigurationProfileIdentifier=profile_id)["InitialConfigurationToken"]
    got = acd.get_latest_configuration(ConfigurationToken=token)
    return got["Configuration"].read(), got.get("ContentType")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Deleting the hosted version a COMPLETE deployment delivered removes it from the store,
    yet the environment keeps serving the deployed bytes to a new configuration session.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")
    left = ctx.time_left()
    left = 300.0 if left is None else left

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-ddv-app-"), Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(app_id or ""), f"CreateApplication returned a malformed Id {app_id!r}"
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-ddv-ds-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, GrowthType="LINEAR",
        ReplicateTo="NONE", Tags=_TAGS,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(strategy_id or ""), (
        f"CreateDeploymentStrategy returned a malformed Id {strategy_id!r}")
    env_id = ac.create_environment(ApplicationId=app_id, Name="live", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(env_id or ""), f"CreateEnvironment returned a malformed Id {env_id!r}"
    profile_id =ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-ddv-cp-"), LocationUri="hosted",
        Type="AWS.Freeform", Tags=_TAGS,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id,
                                                ConfigurationProfileId=profile_id,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(profile_id or ""), (
        f"CreateConfigurationProfile returned a malformed Id {profile_id!r}")

    payload =f'{{"release": "{ctx.unique_name("r")}"}}'.encode()
    number = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=payload,
        ContentType="application/json")["VersionNumber"]
    assert isinstance(number, int) and number >= 1, (
        f"CreateHostedConfigurationVersion returned VersionNumber {number!r}")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number),
        "ResourceNotFoundException"))

    dep = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id, ConfigurationVersion=str(number), Tags=_TAGS)
    dep_number = dep["DeploymentNumber"]
    assert isinstance(dep_number, int) and dep_number >= 1, (
        f"StartDeployment returned DeploymentNumber {dep_number!r}, not a positive integer")
    done = _await_complete(ac, app_id, env_id, dep_number,
                           max(30.0, min(240.0, left - 60.0)))
    assert done["ConfigurationVersion"] == str(number), (
        f"the deployment delivered version {done['ConfigurationVersion']!r}, not {number}")
    before = _served(acd, app_id, env_id, profile_id)
    assert before == (payload, "application/json"), (
        f"before the delete a session was served {before!r}, expected the deployed bytes")

    ac.delete_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number)
    got = _refusal(lambda: ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number))
    gone = (f"Hosted Configuration Version with Application Id {app_id}, Configuration Profile "
            f"Id {profile_id}, and Version {number} could not be found for account {ctx.account}")
    assert got == ("ResourceNotFoundException", gone, 404), (
        f"reading the deleted version gave {got!r}")
    listed = [item["VersionNumber"]
              for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
                  ApplicationId=app_id, ConfigurationProfileId=profile_id)
              for item in page["Items"]]
    assert listed == [], f"the deleted version is still listed: {listed!r}"

    after = _served(acd, app_id, env_id, profile_id)
    assert after == (payload, "application/json"), (
        f"after the delete a new session was served {after!r}, not the deployed bytes")
    env_state = ac.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"]
    assert env_state == "ReadyForDeployment", (
        f"deleting the delivered version moved the environment to {env_state!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
