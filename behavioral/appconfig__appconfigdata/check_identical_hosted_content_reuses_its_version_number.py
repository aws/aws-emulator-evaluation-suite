"""identical-hosted-content-reuses-its-version-number."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identical-hosted-content-reuses-its-version-number"
GROUP = "environment-fidelity"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-content-dedup"}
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
    app_id = ac.create_application(Name=name, Tags=_TAGS)["Id"]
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


@tags('axis:happy-path', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """Creating a hosted configuration version byte-identical to the newest one reuses that
    version number instead of allocating a new one; changing even one byte allocates the next
    number, and the reused version is the one a deployment actually serves."""
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    _, app_id = _new_application(ctx, ac)
    env_id = ac.create_environment(ApplicationId=app_id,
                                   Name=ctx.unique_name("sim2real-scn-env-"), Tags=_TAGS)["Id"]
    cp_id = ac.create_configuration_profile(ApplicationId=app_id,
                                            Name=ctx.unique_name("sim2real-scn-cp-"),
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]

    first = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    assert first == 1, f"the first hosted version is numbered 1, got {first!r}"

    again = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    assert again == first, (
        f"byte-identical content must reuse version {first!r} rather than allocating a new one — an "
        f"emulator that appends doubles the history on every re-run of the estate build; got "
        f"{again!r}"
    )
    numbers = sorted(h["VersionNumber"] for h in _items(
        ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app_id, ConfigurationProfileId=cp_id)))
    assert numbers == [1], (
        f"the profile must still hold exactly one version after the repeated create, got "
        f"{numbers!r}"
    )
    assert ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id,
        VersionNumber=1)["Content"].read() == _V1_BYTES, (
        f"the surviving version must still hold the original bytes"
    )

    # The differential barrier: one byte different DOES allocate the next number.
    changed = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V2_BYTES,
        ContentType="application/json")["VersionNumber"]
    assert changed == 2, (
        f"different content must allocate version 2 — without this the reuse above would also pass "
        f"against an emulator that never creates versions at all; got {changed!r}"
    )
    numbers = sorted(h["VersionNumber"] for h in _items(
        ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app_id, ConfigurationProfileId=cp_id)))
    assert numbers == [1, 2], (
        f"the profile must now hold both versions, got {numbers!r}"
    )

    # And the deduplication is not a read-side illusion: deploying version 1 serves version 1.
    ds_id = _all_at_once_strategy(ctx, ac)
    done = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, 1)
    assert done["State"] == "COMPLETE", f"the deployment must complete, got {done['State']!r}"
    assert _serve(acd, app_id, env_id, cp_id) == _V1_BYTES, (
        f"the reused version must be the one that gets served, got "
        f"{_serve(acd, app_id, env_id, cp_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
