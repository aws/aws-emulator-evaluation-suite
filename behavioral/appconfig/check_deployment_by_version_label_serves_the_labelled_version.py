"""deployment-by-version-label-serves-the-labelled-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-by-version-label-serves-the-labelled-version"
GROUP = "deployment"
SERVICES = ["appconfig", "appconfigdata"]

_ID = re.compile(r"[a-z0-9]{4,7}")
_TAGS = {"sim2real": "appconfig-label-deploy"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_complete(ac, app_id: str, env_id: str, number: int, budget_s: float) -> dict:
    """Read the deployment until it reaches a terminal state; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartDeployment accepts a hosted version's VersionLabel as ConfigurationVersion and deploys that
    version, not the newest one: the deployment records its number and label, and clients get its bytes.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_StartDeployment.html
    """
    ac = ctx.client("appconfig")
    data = ctx.client("appconfigdata")

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-lbl-app-"), Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(app_id), f"CreateApplication returned an Id shaped {app_id!r}"

    env_id = ac.create_environment(ApplicationId=app_id, Name="labelled", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(env_id), f"CreateEnvironment returned an Id shaped {env_id!r}"

    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name="settings", LocationUri="hosted", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id,
                                                ConfigurationProfileId=profile_id,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(profile_id), f"CreateConfigurationProfile returned an Id shaped {profile_id!r}"

    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-lbl-ds-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(strategy_id), f"CreateDeploymentStrategy returned an Id shaped {strategy_id!r}"

    bodies = {
        "release-blue": json.dumps({"palette": "blue", "rev": 1}).encode(),
        "release-green": json.dumps({"palette": "green", "rev": 2}).encode(),
    }
    numbers = {}
    for label, body in bodies.items():
        made = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=body,
            ContentType="application/json", VersionLabel=label)
        numbers[label] = made["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda n=made["VersionNumber"]: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=n),
            "ResourceNotFoundException"))
    assert numbers == {"release-blue": 1, "release-green": 2}, (
        f"hosted versions were numbered {numbers!r}, expected blue=1 and green=2")

    started = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id, ConfigurationVersion="release-blue", Tags=_TAGS)
    assert started["ConfigurationVersion"] == "1", (
        f"a deployment by label 'release-blue' recorded ConfigurationVersion "
        f"{started['ConfigurationVersion']!r}, expected the labelled version '1'")

    left = ctx.time_left()
    left = 300.0 if left is None else left
    done = _wait_complete(ac, app_id, env_id, started["DeploymentNumber"], max(30.0, left - 90.0))
    assert done["State"] == "COMPLETE", f"the labelled deployment ended {done['State']!r}"
    assert (done["ConfigurationVersion"], done.get("VersionLabel")) == ("1", "release-blue"), (
        f"GetDeployment reports version {done['ConfigurationVersion']!r} label "
        f"{done.get('VersionLabel')!r}, expected '1' and 'release-blue'")

    token = data.start_configuration_session(
        ApplicationIdentifier=app_id, EnvironmentIdentifier=env_id,
        ConfigurationProfileIdentifier=profile_id)["InitialConfigurationToken"]
    assert isinstance(token, str) and token, f"StartConfigurationSession returned token {token!r}"
    served = data.get_latest_configuration(ConfigurationToken=token)
    body = served["Configuration"].read()
    assert body == bodies["release-blue"], (
        f"clients were served {body!r}, expected the 'release-blue' bytes, not the newest version")
    assert served.get("VersionLabel") == "release-blue", (
        f"GetLatestConfiguration carried VersionLabel {served.get('VersionLabel')!r}, expected 'release-blue'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
