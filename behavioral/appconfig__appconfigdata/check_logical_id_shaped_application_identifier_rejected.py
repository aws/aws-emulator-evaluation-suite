"""logical-id-shaped-application-identifier-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logical-id-shaped-application-identifier-rejected"
GROUP = "reference-boundary"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-logical-id-rejected"}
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


def _logical_id_shaped(stem: str) -> str:
    """A CloudFormation logical id shape: the stem's alphanumerics plus an 8-hex-digit suffix."""
    alnum = "".join(ch for ch in stem if ch.isalnum())
    return f"{alnum}Application{uuid.uuid4().hex[:8].upper()}"


@tags('axis:rejection', 'concern:negative-classes', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """A CloudFormation-logical-id-shaped identifier is refused at StartConfigurationSession with
    ResourceNotFoundException "Application not found" (one or all three wrong), while the real ids
    and the real names both serve the deployed bytes and nothing is created.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    app_name, app_id = _new_application(ctx, ac)
    env_name = ctx.unique_name("sim2real-scn-env-")
    env_id = ac.create_environment(ApplicationId=app_id, Name=env_name, Tags=_TAGS)["Id"]
    cp_name = ctx.unique_name("sim2real-scn-cp-")
    cp_id = ac.create_configuration_profile(ApplicationId=app_id, Name=cp_name,
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    ds_id = _all_at_once_strategy(ctx, ac)
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    done = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, version)
    assert done["State"] == "COMPLETE", (
        f"the configuration must be deployed before the identifiers are tested, got "
        f"{done['State']!r}"
    )

    # Positive control first: the real ids serve the deployed bytes, and so do the real names.
    assert _serve(acd, app_id, env_id, cp_id) == _V1_BYTES, (
        f"the real identifiers must serve the deployed configuration, got "
        f"{_serve(acd, app_id, env_id, cp_id)!r}"
    )
    assert _serve(acd, app_name, env_name, cp_name) == _V1_BYTES, (
        f"AppConfig accepts names as well as ids, so the name form must serve the same bytes; got "
        f"{_serve(acd, app_name, env_name, cp_name)!r}"
    )

    bogus_app = _logical_id_shaped(app_name)
    code, message = _error(lambda: acd.start_configuration_session(
        ApplicationIdentifier=bogus_app, EnvironmentIdentifier=env_id,
        ConfigurationProfileIdentifier=cp_id))
    assert code == "ResourceNotFoundException", (
        f"a logical-id-shaped application identifier must be refused "
        f"ResourceNotFoundException, got {code!r} for {bogus_app!r}"
    )
    assert message == "Application not found", (
        f"the data plane's refusal says {message!r}, expected 'Application not found'"
    )
    # All three wrong at once still reports the application as the missing resource.
    code, message = _error(lambda: acd.start_configuration_session(
        ApplicationIdentifier=bogus_app,
        EnvironmentIdentifier=_logical_id_shaped(env_name),
        ConfigurationProfileIdentifier=_logical_id_shaped(cp_name)))
    assert code == "ResourceNotFoundException", (
        f"all three identifiers wrong must still be ResourceNotFoundException, got {code!r}"
    )
    assert message == "Application not found", (
        f"with all three wrong the application is still what is reported missing; got {message!r}"
    )
    # The control plane does not know that application either: nothing was silently created.
    code, message = _error(lambda: ac.get_application(ApplicationId=bogus_app))
    assert code == "ResourceNotFoundException", (
        f"the control plane must agree the logical id names nothing, got {code!r}"
    )
    expected = f"Application with Id {bogus_app} could not be found for account {ctx.account}."
    assert message == expected, f"the control plane says {message!r}, expected {expected!r}"
    names = [a["Name"] for a in _items(ac.get_paginator("list_applications").paginate())]
    assert bogus_app not in names, (
        f"the refused identifier must not have created an application; found it among "
        f"{[n for n in names if n.startswith('sim2real-scn-app-')]!r}"
    )
    # And the control still works afterwards, so the refusals changed nothing.
    assert _serve(acd, app_id, env_id, cp_id) == _V1_BYTES, (
        f"the real identifiers must still serve after the refusals, got "
        f"{_serve(acd, app_id, env_id, cp_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
