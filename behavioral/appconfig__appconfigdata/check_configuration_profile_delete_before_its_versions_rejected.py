"""configuration-profile-delete-before-its-versions-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-profile-delete-before-its-versions-rejected"
GROUP = "ordering-boundary"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-profile-delete-ordering"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: The deployed configuration. Two byte-exact documents, so "the data plane serves the deployed
#: version" can be told apart from "the data plane serves something".
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

#: The value a handler that cannot reach AppConfig falls back to.
_DEFAULT_ANSWER = {"useNewBackend": False}


def _error(fn):
    """The botocore (Error.Code, Error.Message) fn() raises; an unexpected success fails loudly."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(
        "the call under test SUCCEEDED where real AWS refuses it — this is an "
        "over-permissiveness failure, not an error-code mismatch"
    )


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


@tags('axis:rejection', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """Deleting a profile that still has hosted versions is refused BadRequestException (exact
    message) and leaves profile, versions and served config intact; once the versions are deleted
    the same call succeeds and the profile reads ResourceNotFoundException.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    _, app_id = _new_application(ctx, ac)
    env_id = ac.create_environment(ApplicationId=app_id,
                                   Name=ctx.unique_name("sim2real-scn-env-"), Tags=_TAGS)["Id"]
    cp_name = ctx.unique_name("sim2real-scn-cp-")
    cp_id = ac.create_configuration_profile(ApplicationId=app_id, Name=cp_name,
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    ds_id = _all_at_once_strategy(ctx, ac)
    v1 = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    v2 = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V2_BYTES,
        ContentType="application/json")["VersionNumber"]
    done = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, v1)
    assert done["State"] == "COMPLETE", f"the deployment must complete, got {done['State']!r}"

    versions = [h["VersionNumber"] for h in _items(
        ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app_id, ConfigurationProfileId=cp_id))]
    assert sorted(versions) == [v1, v2], (
        f"the profile must hold exactly the two versions created, got {sorted(versions)!r}"
    )

    code, message = _error(lambda: ac.delete_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=cp_id))
    assert code == "BadRequestException", (
        f"deleting a profile that still has hosted versions must be refused BadRequestException, "
        f"got {code!r}"
    )
    expected = (f"Cannot delete configuration profile {cp_id} because there are still hosted "
                f"configuration versions existing under it.")
    assert message == expected, f"the refusal says {message!r}, expected {expected!r}"
    # EFFECT ABSENT: the refusal changed nothing — the profile, its versions and what it serves.
    assert ac.get_configuration_profile(ApplicationId=app_id,
                                        ConfigurationProfileId=cp_id)["Name"] == cp_name, (
        f"the refused delete must leave the profile describable and unchanged"
    )
    still = [h["VersionNumber"] for h in _items(
        ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app_id, ConfigurationProfileId=cp_id))]
    assert sorted(still) == [v1, v2], (
        f"the refused delete must leave every hosted version in place, got {sorted(still)!r}"
    )
    assert _serve(acd, app_id, env_id, cp_id) == _V1_BYTES, (
        f"the refused delete must leave the deployed configuration being served, got "
        f"{_serve(acd, app_id, env_id, cp_id)!r}"
    )

    # POSITIVE CONTROL: remove the children, and the SAME call succeeds.
    for number in sorted(still):
        ac.delete_hosted_configuration_version(ApplicationId=app_id,
                                               ConfigurationProfileId=cp_id,
                                               VersionNumber=number)
    assert _items(ac.get_paginator("list_hosted_configuration_versions").paginate(
        ApplicationId=app_id, ConfigurationProfileId=cp_id)) == [], (
        f"every hosted version must be gone before the control delete"
    )
    ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=cp_id,
                                    DeletionProtectionCheck="BYPASS")
    code, message = _error(lambda: ac.get_configuration_profile(ApplicationId=app_id,
                                                               ConfigurationProfileId=cp_id))
    assert code == "ResourceNotFoundException", (
        f"once its versions are gone the profile really deletes and stops resolving, got {code!r} — "
        f"without this the refusal above could be an endpoint that never deletes anything"
    )
    expected = (f"Configuration Profile with Application Id {app_id} and Configuration Profile Id "
                f"{cp_id} could not be found for account {ctx.account}.")
    assert message == expected, f"the deleted profile's read says {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
