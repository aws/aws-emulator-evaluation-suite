"""redeploying-a-new-version-changes-the-bytes-served."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redeploying-a-new-version-changes-the-bytes-served"
GROUP = "propagation"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-redeploy-propagates"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: The deployed configuration. Two byte-exact documents, so "the data plane serves the deployed
#: version" can be told apart from "the data plane serves something".
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

#: The value a handler that cannot reach AppConfig falls back to. AUTHORED here: such a
#: handler logs "Falling back to default: useNewBackend = false" and returns a stub, and what this
#: reproduces is the SHAPE of that fault (an unreachable identifier, a default answer), not its prose.
_DEFAULT_ANSWER = {"useNewBackend": False}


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
    app_id = ac.create_application(Name=name, Description="carved from a sim2real estate",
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


@tags('axis:happy-path', 'concern:data-plane', 'concern:e2e', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """A second deployment really replaces what the data plane serves: the same session parameters
    return the new bytes and never the old ones, and both deployments survive in the environment's
    history.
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
    ds_id = _all_at_once_strategy(ctx, ac)
    v1 = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    v2 = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V2_BYTES,
        ContentType="application/json")["VersionNumber"]
    assert (v1, v2) == (1, 2), (
        f"two distinct contents must number 1 and 2, got {v1!r} and {v2!r}"
    )

    first = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, v1)
    assert first["State"] == "COMPLETE", (
        f"the first deployment must complete, got {first['State']!r}"
    )
    served = _poll_until(lambda: _serve(acd, app_id, env_id, cp_id),
                         lambda b: b == _V1_BYTES, timeout_s=120.0,
                         description="the data plane serves version 1")
    assert served == _V1_BYTES, f"version 1 must be served, got {served!r}"

    second = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, v2)
    assert second["State"] == "COMPLETE", (
        f"the second deployment must complete, got {second['State']!r}"
    )
    assert second["DeploymentNumber"] == first["DeploymentNumber"] + 1, (
        f"deployment numbers increment per environment, got {second['DeploymentNumber']!r} after "
        f"{first['DeploymentNumber']!r}"
    )
    served = _poll_until(lambda: _serve(acd, app_id, env_id, cp_id),
                         lambda b: b == _V2_BYTES, timeout_s=120.0,
                         description="the data plane serves version 2")
    assert served == _V2_BYTES, (
        f"after the second deployment the data plane must serve version 2's bytes, got {served!r}"
    )
    assert served != _V1_BYTES, (
        "the released configuration did not change — the second deployment was cosmetic"
    )
    # Both deployments survive as history, newest first, each naming the version it released.
    listed = _items(ac.get_paginator("list_deployments").paginate(ApplicationId=app_id,
                                                                EnvironmentId=env_id))
    assert [(d["DeploymentNumber"], d["ConfigurationVersion"]) for d in listed] == [
        (second["DeploymentNumber"], str(v2)), (first["DeploymentNumber"], str(v1))], (
        f"the environment must keep both deployments, newest first, each naming its version; got "
        f"{[(d['DeploymentNumber'], d.get('ConfigurationVersion'), d.get('State')) for d in listed]!r}"
    )
    assert ac.get_environment(ApplicationId=app_id,
                              EnvironmentId=env_id)["State"] == "ReadyForDeployment", (
        f"after both deployments settle the environment is ready again, got "
        f"{ac.get_environment(ApplicationId=app_id, EnvironmentId=env_id)['State']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
