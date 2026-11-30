"""completed-deployment-keeps-the-strategy-parameters-it-started-with."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "completed-deployment-keeps-the-strategy-parameters-it-started-with"
GROUP = "deployment"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-strategy-snapshot"}

#: Two byte-exact documents, so "the data plane serves the second deployment" is falsifiable.
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

_TERMINAL_DEPLOYMENT = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_RELEASE_LAG_TIMEOUT_S = 120


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Bounded poll on an observable condition; raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _items(pages):
    """Flatten an AppConfig paginator's pages."""
    return [item for page in pages for item in page.get("Items", [])]


def _purge_application(ac, app_id, timeout_s=240.0):
    """Delete an application and everything beneath it, bottom-up; a failed delete raises."""
    try:
        environments = _items(ac.get_paginator("list_environments").paginate(
            ApplicationId=app_id))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return
        raise
    for env in environments:
        deadline = time.monotonic() + timeout_s
        for dep in _items(ac.get_paginator("list_deployments").paginate(
                ApplicationId=app_id, EnvironmentId=env["Id"])):
            if dep.get("State") in _TERMINAL_DEPLOYMENT:
                continue
            try:
                ac.stop_deployment(ApplicationId=app_id, EnvironmentId=env["Id"],
                                   DeploymentNumber=dep["DeploymentNumber"])
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") not in (
                        "BadRequestException", "ResourceNotFoundException"):
                    raise
        while time.monotonic() < deadline:
            state = ac.get_environment(ApplicationId=app_id,
                                       EnvironmentId=env["Id"]).get("State")
            if state not in ("Deploying", "RollingBack"):
                break
            time.sleep(2.0)
        else:
            raise AssertionError(f"environment {env['Id']} never left a transitional state")
    for profile in _items(ac.get_paginator("list_configuration_profiles").paginate(
            ApplicationId=app_id)):
        for version in _items(ac.get_paginator("list_hosted_configuration_versions").paginate(
                ApplicationId=app_id, ConfigurationProfileId=profile["Id"])):
            ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile["Id"],
                VersionNumber=version["VersionNumber"])
        ac.delete_configuration_profile(ApplicationId=app_id,
                                        ConfigurationProfileId=profile["Id"],
                                        DeletionProtectionCheck="BYPASS")
    for env in _items(ac.get_paginator("list_environments").paginate(ApplicationId=app_id)):
        ac.delete_environment(ApplicationId=app_id, EnvironmentId=env["Id"],
                              DeletionProtectionCheck="BYPASS")
    ac.delete_application(ApplicationId=app_id)


def _delete_strategy(ac, ds_id):
    """Delete the custom strategy; only its own not-found means it is already gone."""
    try:
        ac.delete_deployment_strategy(DeploymentStrategyId=ds_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _deploy(ac, app_id, env_id, ds_id, cp_id, version):
    """Start one deployment and poll it to a terminal state; return the GetDeployment response."""
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=ds_id,
        ConfigurationProfileId=cp_id, ConfigurationVersion=str(version), Tags=_TAGS,
    )["DeploymentNumber"]
    return _poll_until(
        lambda: ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                 DeploymentNumber=number),
        lambda d: d["State"] in _TERMINAL_DEPLOYMENT,
        description=f"deployment {number} reached a terminal state")


def _serve(acd, app, env, cp) -> bytes:
    """The bytes a fresh configuration session serves, polled through the release lag."""
    deadline = time.monotonic() + _RELEASE_LAG_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            token = acd.start_configuration_session(
                ApplicationIdentifier=app, EnvironmentIdentifier=env,
                ConfigurationProfileIdentifier=cp)["InitialConfigurationToken"]
            return acd.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()
        except ClientError as exc:
            last = exc.response.get("Error", {})
            if last.get("Code") != "ResourceNotFoundException":
                raise
            time.sleep(3.0)
    raise AssertionError(
        f"no configuration session opened within {_RELEASE_LAG_TIMEOUT_S}s; last error {last!r}"
    )


@tags('axis:happy-path', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """A deployment records the strategy parameters it started with: after UpdateDeploymentStrategy
    the completed deployment still reports the old growth factor and description, while the next
    deployment carries the new ones, so the deployment history stays an accurate audit trail.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-scn-app-"), Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ac, app_id))
    env_id = ac.create_environment(ApplicationId=app_id,
                                   Name=ctx.unique_name("sim2real-scn-env-"), Tags=_TAGS)["Id"]
    cp_id = ac.create_configuration_profile(ApplicationId=app_id,
                                            Name=ctx.unique_name("sim2real-scn-cp-"),
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    ds_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-scn-ds-"), Description="all at once",
        DeploymentDurationInMinutes=0, GrowthFactor=100, GrowthType="LINEAR",
        FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _delete_strategy(ac, ds_id))

    v1 = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    first = _deploy(ac, app_id, env_id, ds_id, cp_id, v1)
    assert first["State"] == "COMPLETE", f"the first deployment ended {first['State']!r}"
    assert first["GrowthFactor"] == 100.0, (
        f"the first deployment must copy GrowthFactor 100.0 from its strategy, got "
        f"{first['GrowthFactor']!r}"
    )

    updated = ac.update_deployment_strategy(DeploymentStrategyId=ds_id, GrowthFactor=50.0,
                                            Description="half per step")
    assert (updated["GrowthFactor"], updated["Description"]) == (50.0, "half per step"), (
        f"UpdateDeploymentStrategy must apply the new growth factor and description, got "
        f"{updated!r}"
    )
    reread = ac.get_deployment_strategy(DeploymentStrategyId=ds_id)
    assert (reread["GrowthFactor"], reread["Description"]) == (50.0, "half per step"), (
        f"GetDeploymentStrategy must read back the update, got {reread!r}"
    )

    # The completed deployment is a snapshot: the strategy update does not rewrite it.
    again = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                              DeploymentNumber=first["DeploymentNumber"])
    assert again["DeploymentStrategyId"] == ds_id, (
        f"the first deployment must still name its strategy, got {again['DeploymentStrategyId']!r}"
    )
    assert again["GrowthFactor"] == 100.0, (
        f"a completed deployment must keep the GrowthFactor it ran with (100.0) after the strategy "
        f"changed to 50.0, got {again['GrowthFactor']!r}"
    )
    assert (again["DeploymentDurationInMinutes"], again["FinalBakeTimeInMinutes"]) == (0, 0), (
        f"a completed deployment must keep its 0/0 timings, got "
        f"{(again['DeploymentDurationInMinutes'], again['FinalBakeTimeInMinutes'])!r}"
    )

    v2 = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V2_BYTES,
        ContentType="application/json")["VersionNumber"]
    second = _deploy(ac, app_id, env_id, ds_id, cp_id, v2)
    assert second["State"] == "COMPLETE", f"the second deployment ended {second['State']!r}"
    assert second["DeploymentNumber"] == first["DeploymentNumber"] + 1, (
        f"the second deployment must be number {first['DeploymentNumber'] + 1}, got "
        f"{second['DeploymentNumber']!r}"
    )
    assert second["GrowthFactor"] == 50.0, (
        f"a deployment started after the update must copy the new GrowthFactor 50.0, got "
        f"{second['GrowthFactor']!r}"
    )
    assert second["ConfigurationVersion"] == str(v2), (
        f"the second deployment must name version {v2!r}, got {second['ConfigurationVersion']!r}"
    )

    summaries = {d["DeploymentNumber"]: d for d in _items(
        ac.get_paginator("list_deployments").paginate(ApplicationId=app_id,
                                                      EnvironmentId=env_id))}
    assert sorted(summaries) == [first["DeploymentNumber"], second["DeploymentNumber"]], (
        f"exactly the two deployments must be listed, got {sorted(summaries)!r}"
    )
    assert summaries[first["DeploymentNumber"]]["GrowthFactor"] == 100.0, (
        f"ListDeployments must report the first deployment's own GrowthFactor 100.0, got "
        f"{summaries[first['DeploymentNumber']]['GrowthFactor']!r}"
    )
    assert summaries[second["DeploymentNumber"]]["GrowthFactor"] == 50.0, (
        f"ListDeployments must report the second deployment's GrowthFactor 50.0, got "
        f"{summaries[second['DeploymentNumber']]['GrowthFactor']!r}"
    )

    served = _poll_until(lambda: _serve(acd, app_id, env_id, cp_id), lambda b: b == _V2_BYTES,
                         timeout_s=120.0,
                         description="the data plane serves the second deployment")
    assert served == _V2_BYTES, f"the data plane must serve {_V2_BYTES!r}, got {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
