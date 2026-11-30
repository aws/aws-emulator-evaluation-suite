"""renamed-applications-old-name-keeps-resolving-to-its-original-owner-after-reassignment."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "renamed-applications-old-name-keeps-resolving-to-its-original-owner-after-reassignment"
GROUP = "identity-boundary"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-renamed-application"}

_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

_TERMINAL_DEPLOYMENT = ("COMPLETE", "ROLLED_BACK", "REVERTED")


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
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


def _session(acd, app, env, cp):
    """('ok', bytes) for a session that serves, or ('error', (code, message)) for a refusal."""
    try:
        token = acd.start_configuration_session(
            ApplicationIdentifier=app, EnvironmentIdentifier=env,
            ConfigurationProfileIdentifier=cp)["InitialConfigurationToken"]
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return "error", (err.get("Code"), err.get("Message"))
    return "ok", acd.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()


@tags('axis:happy-path', 'concern:data-plane', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """UpdateApplication frees an application's old name at the control plane, but AppConfigData
    keeps resolving that name to the ORIGINAL application's deployed bytes even after a second
    application legitimately claims it: the data-plane name index does not follow a rename.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    old_name = ctx.unique_name("sim2real-scn-app-")
    new_name = ctx.unique_name("sim2real-scn-app-")
    app_id = ac.create_application(Name=old_name, Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ac, app_id))
    env_name = ctx.unique_name("sim2real-scn-env-")
    env_id = ac.create_environment(ApplicationId=app_id, Name=env_name, Tags=_TAGS)["Id"]
    cp_name = ctx.unique_name("sim2real-scn-cp-")
    cp_id = ac.create_configuration_profile(ApplicationId=app_id, Name=cp_name,
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    ds_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-scn-ds-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100, GrowthType="LINEAR", FinalBakeTimeInMinutes=0, ReplicateTo="NONE",
        Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _delete_strategy(ac, ds_id))
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=ds_id,
        ConfigurationProfileId=cp_id, ConfigurationVersion=str(version), Tags=_TAGS,
    )["DeploymentNumber"]
    done = _poll_until(
        lambda: ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                 DeploymentNumber=number),
        lambda d: d["State"] in _TERMINAL_DEPLOYMENT,
        description="the deployment reached a terminal state")
    assert done["State"] == "COMPLETE", f"the deployment must complete, got {done['State']!r}"

    # Positive control: the original name serves the deployed bytes.
    before = _poll_until(lambda: _session(acd, old_name, env_name, cp_name),
                         lambda r: r == ("ok", _V1_BYTES), timeout_s=120.0,
                         description="the original name serves the deployed configuration")
    assert before == ("ok", _V1_BYTES), f"the original name served {before!r}"

    renamed = ac.update_application(ApplicationId=app_id, Name=new_name)
    assert (renamed["Id"], renamed["Name"]) == (app_id, new_name), (
        f"UpdateApplication must keep the id and apply the new name, got {renamed!r}"
    )
    got = ac.get_application(ApplicationId=app_id)
    assert got["Name"] == new_name, f"GetApplication reads back {got['Name']!r}, not {new_name!r}"

    after_new = _poll_until(lambda: _session(acd, new_name, env_name, cp_name),
                            lambda r: r == ("ok", _V1_BYTES),
                            description="the new name serves the deployed configuration")
    assert after_new == ("ok", _V1_BYTES), f"the new name served {after_new!r}"

    by_id = _session(acd, app_id, env_id, cp_id)
    assert by_id == ("ok", _V1_BYTES), (
        f"the rename must not change what the application id serves, got {by_id!r}"
    )

    # The old name is NOT refused: AppConfigData keeps resolving it to app_id's own bytes.
    still_old = _session(acd, old_name, env_name, cp_name)
    assert still_old == ("ok", _V1_BYTES), (
        f"the freed old name must still resolve to the original application's bytes, got "
        f"{still_old!r}"
    )

    # The control plane agrees the name is free: a second, unrelated application can claim it.
    second_name = old_name
    second_id = ac.create_application(Name=second_name, Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ac, second_id))
    assert second_id != app_id, f"a freed name must create a NEW application, got {second_id!r}"
    assert ac.get_application(ApplicationId=second_id)["Name"] == second_name, (
        f"the second application must describe as {second_name!r}"
    )
    second_env_name = ctx.unique_name("sim2real-scn-env2-")
    second_env_id = ac.create_environment(ApplicationId=second_id, Name=second_env_name,
                                          Tags=_TAGS)["Id"]
    second_cp_name = ctx.unique_name("sim2real-scn-cp2-")
    second_cp_id = ac.create_configuration_profile(ApplicationId=second_id, Name=second_cp_name,
                                                    LocationUri="hosted", Type="AWS.Freeform",
                                                    Tags=_TAGS)["Id"]
    second_version = ac.create_hosted_configuration_version(
        ApplicationId=second_id, ConfigurationProfileId=second_cp_id, Content=_V2_BYTES,
        ContentType="application/json")["VersionNumber"]
    second_number = ac.start_deployment(
        ApplicationId=second_id, EnvironmentId=second_env_id, DeploymentStrategyId=ds_id,
        ConfigurationProfileId=second_cp_id, ConfigurationVersion=str(second_version), Tags=_TAGS,
    )["DeploymentNumber"]
    second_done = _poll_until(
        lambda: ac.get_deployment(ApplicationId=second_id, EnvironmentId=second_env_id,
                                 DeploymentNumber=second_number),
        lambda d: d["State"] in _TERMINAL_DEPLOYMENT,
        description="the second application's deployment reached a terminal state")
    assert second_done["State"] == "COMPLETE", (
        f"the second application's deployment must complete, got {second_done['State']!r}"
    )

    # The SAME name, scoped to the legitimate new owner's own environment and profile, is refused:
    # the data-plane identifier is still bound to the FIRST application that ever held the name,
    # not to whoever the control plane says owns it now.
    via_new_owner = _session(acd, old_name, second_env_name, second_cp_name)
    assert via_new_owner == ("error", ("ResourceNotFoundException", "ConfigurationProfile not found")), (
        f"the name, scoped to its new legitimate owner, must stay refused rather than serve that "
        f"owner's own deployed bytes, got {via_new_owner!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
