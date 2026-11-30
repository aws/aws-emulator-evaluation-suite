"""hosted-configuration-version-is-served-byte-exactly."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-configuration-version-is-served-byte-exactly"
GROUP = "data-plane"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-served-bytes"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: Two byte-exact documents, so "the data plane serves the DEPLOYED version" can be told apart
#: from "the data plane serves the newest CREATED version".
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Bounded poll on an OBSERVABLE condition — never a fixed sleep standing in for a wait."""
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
    """Flatten an AppConfig paginator's pages.

    Spelled as `get_paginator(...)` at each call site on purpose: tools/build_manifest reads the
    operation name out of that string constant, so a bound method would drop the List ops.
    """
    return [item for page in pages for item in page.get("Items", [])]


def _purge_application(ctx, ac, app_id, timeout_s=240.0):
    """Delete an application and everything beneath it, bottom-up.

    Registered immediately after `create_application`, because it is the one callable that really
    undoes it: AppConfig refuses to delete an application that still has environments, refuses to
    delete a configuration profile that still has hosted versions, and puts a deletion-protection
    window on environments and profiles that a recent request has touched (this account reports
    `DeletionProtection {'Enabled': True, 'ProtectionPeriodInMinutes': 60}`), which is why the two
    deletes pass `DeletionProtectionCheck="BYPASS"` explicitly.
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
    app_id = ac.create_application(Name=name, Description="hosted configuration estate",
                                   Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ctx, ac, app_id))
    return name, app_id


def _all_at_once_strategy(ctx, ac):
    """A 0-minute / 0-bake / 100%-growth strategy, so a deployment completes at once.

    The default AppConfig strategy ramps over 20 minutes with a 10-minute bake; nothing here polls
    a configuration, so the gradual-rollout safety is pure wall clock.
    """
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
    """A FRESH configuration session token, polled through the release lag.

    Two measured facts shape this. (1) The appconfigdata data plane lags a deployment reaching
    COMPLETE: the first session opened straight after COMPLETE can still be refused
    `ResourceNotFoundException` with "Deployment not found". (2) A brand-new session every time,
    rather than chaining next-poll tokens, because a token presented before the session's own
    NextPollIntervalInSeconds is refused outright.

    The poll can only remove that race: every caller asserts on the BYTES this session serves, so a
    configuration that never becomes readable still fails the check, and one that serves the wrong
    document fails it with what was actually served.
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


@tags('axis:happy-path', 'concern:data-plane', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """The data plane serves the DEPLOYED hosted configuration version's bytes byte-for-byte,
    with its declared content type and a default 60s poll interval — and keeps serving exactly
    those bytes after a second version is CREATED but never deployed.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    _, app_id = _new_application(ctx, ac)
    env_id = ac.create_environment(ApplicationId=app_id,
                                   Name=ctx.unique_name("sim2real-scn-env-"), Tags=_TAGS)["Id"]
    cp_id = ac.create_configuration_profile(ApplicationId=app_id,
                                            Name=ctx.unique_name("sim2real-scn-cp-"),
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    created = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")
    assert created["VersionNumber"] == 1, (
        f"the first hosted version of a profile is numbered 1, got {created['VersionNumber']!r}"
    )

    ds_id = _all_at_once_strategy(ctx, ac)
    done = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, 1)
    assert done["State"] == "COMPLETE", f"the deployment must complete, got {done['State']!r}"

    token = _open_session(acd, app_id, env_id, cp_id)
    assert len(token) > 40, (
        f"an initial configuration token is an opaque encrypted blob, not a handle: got "
        f"{len(token)} characters, {token[:24]!r}"
    )
    got = acd.get_latest_configuration(ConfigurationToken=token)
    body = got["Configuration"].read()
    assert body == _V1_BYTES, (
        f"the deployed bytes must be served verbatim; got {body!r}, deployed {_V1_BYTES!r}"
    )
    assert json.loads(body) == {"useNewBackend": True}, (
        f"the served bytes must still parse to the declared document, got {body!r}"
    )
    assert got["ContentType"] == "application/json", (
        f"the data plane echoes the version's declared content type, got {got['ContentType']!r}"
    )
    assert got["NextPollIntervalInSeconds"] == 60, (
        f"a session's default poll interval is 60 seconds, got "
        f"{got.get('NextPollIntervalInSeconds')!r}"
    )
    assert got["NextPollConfigurationToken"], (
        f"the read must hand back a token for the next poll, got {sorted(got)!r}"
    )

    # A second hosted version is CREATED — the control plane stores it, numbers it 2, and keeps
    # version 1 untouched — but it is never DEPLOYED. The data plane has no notion of "latest
    # created"; it only ever serves what the environment's own deployment history released.
    created_v2 = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V2_BYTES,
        ContentType="application/json")
    assert created_v2["VersionNumber"] == 2, (
        f"a second, different hosted version is numbered 2, got {created_v2['VersionNumber']!r}"
    )
    stored_v2 = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, VersionNumber=2)
    assert stored_v2["Content"].read() == _V2_BYTES, (
        "the control plane must hand back version 2's exact bytes once it is stored"
    )
    stored_v1 = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, VersionNumber=1)
    assert stored_v1["Content"].read() == _V1_BYTES, (
        "creating version 2 must not mutate version 1's stored bytes"
    )

    still_served = _serve(acd, app_id, env_id, cp_id)
    assert still_served == _V1_BYTES, (
        f"an undeployed version must not change what the data plane serves; expected "
        f"{_V1_BYTES!r}, got {still_served!r}"
    )
    assert still_served != _V2_BYTES, (
        "the data plane served the newest CREATED version rather than the newest DEPLOYED one"
    )

    listed = _items(ac.get_paginator("list_deployments").paginate(
        ApplicationId=app_id, EnvironmentId=env_id))
    assert [d["ConfigurationVersion"] for d in listed] == ["1"], (
        f"only version 1 was ever deployed to this environment, got "
        f"{[d['ConfigurationVersion'] for d in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
