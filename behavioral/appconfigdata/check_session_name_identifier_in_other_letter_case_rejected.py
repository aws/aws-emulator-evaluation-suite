"""session-name-identifier-in-other-letter-case-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-name-identifier-in-other-letter-case-rejected"
GROUP = "session-identifiers"
SERVICES = ["appconfigdata"]

_TAG = {"sim2real": "appconfigdata-name-case"}


def _teardown(undo, *not_found):
    """A cleanup where only the resource's own not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _id(value, what):
    """An AppConfig resource id as the model's pattern defines it."""
    assert isinstance(value, str) and re.fullmatch(r"[a-z0-9]{4,7}", value), f"{what} id has the wrong shape: {value!r}"
    return value


def _number(value, what):
    """A version or deployment number: a positive integer."""
    assert type(value) is int and value >= 1, f"{what} number has the wrong shape: {value!r}"
    return value


def _refusal(fn):
    """The (code, message, ResourceType, ReferencedBy) of a refused call; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        body = exc.response
        return (
            body["Error"]["Code"],
            body["Error"].get("Message"),
            body.get("ResourceType"),
            body.get("ReferencedBy"),
        )
    raise AssertionError(f"the session was expected to be refused but opened: {result!r}")


def _open_session(appconfigdata, budget_s, **identifiers):
    """Open a session, waiting out the short window before a completed deployment is served."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            token = appconfigdata.start_configuration_session(**identifiers)["InitialConfigurationToken"]
            assert re.fullmatch(r"\S{1,8192}", token), f"initial token has the wrong shape: {token!r}"
            return token
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartConfigurationSession matches application, environment and profile names exactly: a name
    differing only in letter case is refused ResourceNotFoundException naming the type and member,
    while the exact names, alone or mixed with ids, open sessions that serve the deployed content.
    """
    appconfig = ctx.client("appconfig")
    appconfigdata = ctx.client("appconfigdata")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(150.0, left / 5))

    app_name = ctx.unique_name("sim2real-case-app-")
    env_name = ctx.unique_name("sim2real-case-env-")
    profile_name = ctx.unique_name("sim2real-case-prof-")
    for name in (app_name, env_name, profile_name):
        assert name.upper() != name, f"name {name!r} has no letter to change the case of"

    app_id = _id(appconfig.create_application(Name=app_name, Tags=_TAG)["Id"], "application")
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id), "ResourceNotFoundException"))
    env_id = _id(appconfig.create_environment(ApplicationId=app_id, Name=env_name, Tags=_TAG)["Id"], "environment")
    ctx.on_cleanup(
        _teardown(
            lambda: appconfig.delete_environment(
                ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"
            ),
            "ResourceNotFoundException",
        )
    )
    strategy_id = _id(
        appconfig.create_deployment_strategy(
            Name=ctx.unique_name("sim2real-case-now-"),
            DeploymentDurationInMinutes=0,
            GrowthFactor=100.0,
            FinalBakeTimeInMinutes=0,
            ReplicateTo="NONE",
            Tags=_TAG,
        )["Id"],
        "deployment strategy",
    )
    ctx.on_cleanup(
        _teardown(lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id), "ResourceNotFoundException")
    )
    profile_id = _id(
        appconfig.create_configuration_profile(ApplicationId=app_id, Name=profile_name, LocationUri="hosted", Tags=_TAG)[
            "Id"
        ],
        "configuration profile",
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appconfig.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, DeletionProtectionCheck="BYPASS"
            ),
            "ResourceNotFoundException",
        )
    )
    content = b'{"served-by": "exact-name"}'
    version = _number(
        appconfig.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=content, ContentType="application/json"
        )["VersionNumber"],
        "hosted configuration version",
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appconfig.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version
            ),
            "ResourceNotFoundException",
        )
    )
    number = _number(
        appconfig.start_deployment(
            ApplicationId=app_id,
            EnvironmentId=env_id,
            DeploymentStrategyId=strategy_id,
            ConfigurationProfileId=profile_id,
            ConfigurationVersion=str(version),
            Tags=_TAG,
        )["DeploymentNumber"],
        "deployment",
    )
    deadline = time.monotonic() + wait_s
    while True:
        state = appconfig.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)["State"]
        if state == "COMPLETE":
            break
        if state in ("ROLLED_BACK", "REVERTED") or time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} ended at {state!r}, expected COMPLETE")
        time.sleep(2)

    exact = {
        "ApplicationIdentifier": app_name,
        "EnvironmentIdentifier": env_name,
        "ConfigurationProfileIdentifier": profile_name,
    }
    # Positive control: the exact names, and the names mixed with the application id.
    for identifiers in (exact, dict(exact, ApplicationIdentifier=app_id)):
        token = _open_session(appconfigdata, wait_s, **identifiers)
        served = appconfigdata.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()
        assert served == content, f"session {sorted(identifiers.values())!r} served {served!r}, expected {content!r}"

    # Break one member at a time: the same name in upper case.
    for member, resource_type in (
        ("ApplicationIdentifier", "Application"),
        ("EnvironmentIdentifier", "Environment"),
        ("ConfigurationProfileIdentifier", "ConfigurationProfile"),
    ):
        folded = exact[member].upper()
        got = _refusal(lambda m=member, f=folded: appconfigdata.start_configuration_session(**dict(exact, **{m: f})))
        expected = ("ResourceNotFoundException", f"{resource_type} not found", resource_type, {member: folded})
        assert got == expected, f"{member} in upper case: got {got!r}, expected {expected!r}"

    # The refusals changed nothing: the exact names still open a session serving the same content.
    token = _open_session(appconfigdata, wait_s, **exact)
    served = appconfigdata.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()
    assert served == content, f"after the refusals the exact names served {served!r}, expected {content!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
