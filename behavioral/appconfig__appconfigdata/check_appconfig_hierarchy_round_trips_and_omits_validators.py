"""appconfig-hierarchy-round-trips-and-omits-validators."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appconfig-hierarchy-round-trips-and-omits-validators"
GROUP = "control-plane-round-trip"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-hierarchy-round-trip"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: The deployed configuration. Two byte-exact documents, so "the data plane serves the deployed
#: version" can be told apart from "the data plane serves something".
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

#: The value a handler that cannot reach AppConfig falls back to.
_DEFAULT_ANSWER = {"useNewBackend": False}


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate holds, failing after timeout_s."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_TERMINAL_DEPLOYMENT = ("COMPLETE", "ROLLED_BACK", "REVERTED")


def _items(pages):
    """Flatten an AppConfig paginator's pages."""
    return [item for page in pages for item in page.get("Items", [])]


def _purge_application(ctx, ac, app_id, timeout_s=240.0):
    """Delete an application and everything beneath it, bottom-up.

    AppConfig refuses to delete an application with environments or a profile with hosted versions,
    and deletion protection covers recently touched environments and profiles, hence BYPASS.
    """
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
        state = None
        while time.monotonic() < deadline:
            state = ac.get_environment(ApplicationId=app_id,
                                       EnvironmentId=env["Id"]).get("State")
            if state not in ("Deploying", "RollingBack"):
                break
            time.sleep(2.0)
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


def _new_application(ctx, ac):
    """One application, with its whole-subtree teardown registered before anything is put in it."""
    name = ctx.unique_name("sim2real-scn-app-")
    app_id = ac.create_application(Name=name, Description="carved from a sim2real estate",
                                   Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ctx, ac, app_id))
    return name, app_id


def _all_at_once_strategy(ctx, ac):
    """A 0-minute / 0-bake / 100%-growth strategy; the default ramps 20 min with a 10-min bake."""
    ds_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-scn-ds-"), DeploymentDurationInMinutes=0, GrowthFactor=100,
        GrowthType="LINEAR", FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=ds_id))
    return ds_id


def _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, version):
    """Start one deployment and poll it to a TERMINAL state; return the get_deployment response."""
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=ds_id,
        ConfigurationProfileId=cp_id, ConfigurationVersion=str(version), Tags=_TAGS,
    )["DeploymentNumber"]
    return _poll_until(
        lambda: ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                 DeploymentNumber=number),
        lambda d: d["State"] in _TERMINAL_DEPLOYMENT,
        description=f"deployment {number} reached a terminal state")


_RELEASE_LAG_TIMEOUT_S = 120


def _open_session(acd, app, env, cp) -> str:
    """A fresh configuration session token, polled through the release lag.

    Right after COMPLETE the data plane can still answer ResourceNotFoundException; a fresh session
    avoids chained tokens being refused before NextPollIntervalInSeconds elapses.
    """
    deadline = time.monotonic() + _RELEASE_LAG_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            return acd.start_configuration_session(
                ApplicationIdentifier=app, EnvironmentIdentifier=env,
                ConfigurationProfileIdentifier=cp)["InitialConfigurationToken"]
        except ClientError as exc:
            last = exc.response.get("Error", {})
            if last.get("Code") != "ResourceNotFoundException":
                raise
            time.sleep(3.0)
    raise AssertionError(
        f"no configuration session opened within {_RELEASE_LAG_TIMEOUT_S}s of the deployment "
        f"completing; last error {last!r}"
    )


def _serve(acd, app, env, cp) -> bytes:
    """The bytes the data plane currently serves, through one fresh session."""
    return acd.get_latest_configuration(
        ConfigurationToken=_open_session(acd, app, env, cp))["Configuration"].read()


@tags('axis:happy-path', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """The application/environment/profile hierarchy round-trips names and defaults, and a profile
    with no validators has no `Validators` key at all (not an empty list) while a sibling that
    declares one reports it; the deployed version is then served by appconfigdata.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    app_name, app_id = _new_application(ctx, ac)
    assert app_id and "/" not in app_id, (
        f"the application id must be an opaque identifier, not a path or a name; got {app_id!r}"
    )
    app = ac.get_application(ApplicationId=app_id)
    assert app["Name"] == app_name, f"the application name must round-trip, got {app['Name']!r}"
    assert app["Description"] == "carved from a sim2real estate", (
        f"the description must round-trip, got {app.get('Description')!r}"
    )

    env_name = ctx.unique_name("sim2real-scn-env-")
    env_id = ac.create_environment(ApplicationId=app_id, Name=env_name,
                                   Description="the deployment target", Tags=_TAGS)["Id"]
    env = ac.get_environment(ApplicationId=app_id, EnvironmentId=env_id)
    assert env["Name"] == env_name, f"the environment name must round-trip, got {env['Name']!r}"
    assert env["ApplicationId"] == app_id, (
        f"the environment must report its parent application, got {env['ApplicationId']!r}"
    )
    assert env["State"] == "ReadyForDeployment", (
        f"a fresh environment with no deployment is ReadyForDeployment, got {env['State']!r}"
    )
    assert "Monitors" not in env, (
        f"no monitors were declared, so the key must be absent rather than an empty list; got "
        f"{env.get('Monitors')!r}"
    )

    cp_name = ctx.unique_name("sim2real-scn-cp-")
    cp_id = ac.create_configuration_profile(ApplicationId=app_id, Name=cp_name,
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    cp = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=cp_id)
    assert cp["Name"] == cp_name, f"the profile name must round-trip, got {cp['Name']!r}"
    assert cp["LocationUri"] == "hosted", (
        f"a hosted profile reports LocationUri 'hosted' verbatim, got {cp['LocationUri']!r}"
    )
    assert cp["Type"] == "AWS.Freeform", f"the profile type must round-trip, got {cp['Type']!r}"
    # THE claim: an omission stays an omission.
    assert "Validators" not in cp, (
        f"this profile declared no validators, so the key must be ABSENT — an emulator that returns "
        f"an empty list has turned an unguarded profile into a declared-and-empty one; got "
        f"{cp.get('Validators')!r}"
    )
    assert "RetrievalRoleArn" not in cp, (
        f"a hosted profile needs no retrieval role, so the key must be absent; got "
        f"{cp.get('RetrievalRoleArn')!r}"
    )

    # The differential barrier: a sibling that DOES declare a validator reports it, so the absence
    # above is the declaration and not an unimplemented field.
    guarded_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-scn-cp-guarded-"),
        LocationUri="hosted", Type="AWS.Freeform", Tags=_TAGS,
        Validators=[{"Type": "JSON_SCHEMA", "Content": json.dumps(
            {"$schema": "http://json-schema.org/draft-07/schema#",
             "type": "object"})}])["Id"]
    guarded = ac.get_configuration_profile(ApplicationId=app_id,
                                           ConfigurationProfileId=guarded_id)
    assert [v["Type"] for v in guarded["Validators"]] == ["JSON_SCHEMA"], (
        f"a declared validator must round-trip as a list of maps, got "
        f"{guarded.get('Validators')!r}"
    )
    assert json.loads(guarded["Validators"][0]["Content"]) == {
            "$schema": "http://json-schema.org/draft-07/schema#", "type": "object"}, (
        f"the validator's content must survive as the exact document declared, got "
        f"{guarded['Validators'][0]!r}"
    )

    # The hierarchy is real, not merely described: a deployment of it reaches the data plane.
    ds_id = _all_at_once_strategy(ctx, ac)
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    done = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, version)
    assert done["State"] == "COMPLETE", f"the deployment must complete, got {done['State']!r}"
    assert _serve(acd, app_id, env_id, cp_id) == _V1_BYTES, (
        f"the described hierarchy must actually serve its configuration, got "
        f"{_serve(acd, app_id, env_id, cp_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
