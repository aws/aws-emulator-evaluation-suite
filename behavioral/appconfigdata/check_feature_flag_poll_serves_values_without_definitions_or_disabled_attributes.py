"""feature-flag-poll-serves-values-without-definitions-or-disabled-attributes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "feature-flag-poll-serves-values-without-definitions-or-disabled-attributes"
GROUP = "feature-flags"
SERVICES = ["appconfigdata"]

_TAG = {"sim2real": "appconfigdata-flag-values-only"}


def _flag_document(checkout_on: bool, legacy_on: bool) -> dict:
    """Two flags whose definitions carry names, descriptions, constraints and a deprecation."""
    return {
        "version": "1",
        "flags": {
            "checkout": {
                "name": "Checkout",
                "description": "staged checkout flow",
                "attributes": {
                    "limit": {
                        "description": "basket size cap",
                        "constraints": {"type": "number", "minimum": 1, "maximum": 50, "required": True},
                    },
                    "theme": {"constraints": {"type": "string", "enum": ["dark", "light"]}},
                },
            },
            "legacy": {
                "name": "Legacy",
                "_deprecation": {"status": "planned"},
                "attributes": {"mode": {"constraints": {"type": "string"}}},
            },
        },
        "values": {
            "checkout": {"enabled": checkout_on, "limit": 20, "theme": "dark"},
            "legacy": {"enabled": legacy_on, "mode": "slow"},
        },
    }


def _served_form(document: dict) -> dict:
    """Each flag's enabled value, plus its attribute values only while it is enabled."""
    served = {}
    for key, value in document["values"].items():
        entry = {"enabled": value["enabled"]}
        if value["enabled"]:
            entry.update({k: v for k, v in value.items() if k != "enabled"})
        served[key] = entry
    return served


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


def _deploy(appconfig, app_id, env_id, profile_id, strategy_id, version, budget_s):
    started = appconfig.start_deployment(
        ApplicationId=app_id,
        EnvironmentId=env_id,
        DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id,
        ConfigurationVersion=str(version),
        Tags=_TAG,
    )
    number = _number(started["DeploymentNumber"], "deployment")
    deadline = time.monotonic() + budget_s
    while True:
        state = appconfig.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number
        )["State"]
        if state == "COMPLETE":
            return
        if state in ("ROLLED_BACK", "REVERTED"):
            raise AssertionError(f"deployment {number} ended {state!r}, expected COMPLETE")
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _open_session(appconfigdata, app_id, env_id, profile_id, budget_s):
    """Start a session, waiting out the short window before a completed deployment is served."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            token = appconfigdata.start_configuration_session(
                ApplicationIdentifier=app_id,
                EnvironmentIdentifier=env_id,
                ConfigurationProfileIdentifier=profile_id,
            )["InitialConfigurationToken"]
            assert re.fullmatch(r"\S{1,8192}", token), f"initial token has the wrong shape: {token!r}"
            return token
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _poll_until(appconfigdata, token, wanted, budget_s):
    """Poll a session until it serves ``wanted``; return the parsed body and the next token."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        resp = appconfigdata.get_latest_configuration(ConfigurationToken=token)
        token = resp["NextPollConfigurationToken"]
        assert re.fullmatch(r"\S{1,8192}", token), f"next poll token has the wrong shape: {token!r}"
        body = resp["Configuration"].read()
        if body:
            last = (resp["ContentType"], json.loads(body))
            if last[1] == wanted:
                return last, token
        if time.monotonic() > deadline:
            raise AssertionError(f"the session never served {wanted!r}; last non-empty answer {last!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A feature-flags profile serves only each flag's enabled value and, for an enabled flag, its
    attribute values: names, descriptions, constraints and deprecations are stripped.
    """
    appconfig = ctx.client("appconfig")
    appconfigdata = ctx.client("appconfigdata")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(150.0, left / 6))

    app_id = _id(appconfig.create_application(Name=ctx.unique_name("sim2real-ffv-app-"), Tags=_TAG)["Id"], "application")
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id), "ResourceNotFoundException"))
    env_id = _id(
        appconfig.create_environment(ApplicationId=app_id, Name=ctx.unique_name("sim2real-ffv-env-"), Tags=_TAG)["Id"],
        "environment",
    )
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
            Name=ctx.unique_name("sim2real-ffv-now-"),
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
        appconfig.create_configuration_profile(
            ApplicationId=app_id,
            Name=ctx.unique_name("sim2real-ffv-flags-"),
            LocationUri="hosted",
            Type="AWS.AppConfig.FeatureFlags",
            Tags=_TAG,
        )["Id"],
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

    versions = []
    for checkout_on, legacy_on in ((True, False), (False, True)):
        content = json.dumps(_flag_document(checkout_on, legacy_on)).encode("utf-8")
        number = _number(
            appconfig.create_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=content, ContentType="application/json"
            )["VersionNumber"],
            "hosted configuration version",
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=number: appconfig.delete_hosted_configuration_version(
                    ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=n
                ),
                "ResourceNotFoundException",
            )
        )
        versions.append(number)

    # The stored version keeps the whole definition, so the stripping happens on the data plane.
    stored = json.loads(
        appconfig.get_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=versions[0]
        )["Content"].read()
    )
    stored_limit = stored["flags"]["checkout"]["attributes"]["limit"]
    assert stored_limit["constraints"]["maximum"] == 50, f"stored definition lost its constraints: {stored_limit!r}"
    assert stored["values"]["legacy"]["mode"] == "slow", f"stored values lost the disabled flag's attribute: {stored['values']!r}"

    first = _served_form(_flag_document(True, False))
    _deploy(appconfig, app_id, env_id, profile_id, strategy_id, versions[0], wait_s)
    token = _open_session(appconfigdata, app_id, env_id, profile_id, wait_s)
    (content_type, served), token = _poll_until(appconfigdata, token, first, wait_s)
    assert content_type == "application/json", f"flag data served as {content_type!r}, expected application/json"
    assert served == first, f"first deployment served {served!r}, expected {first!r}"

    # Toggling both flags moves the attribute values with the enabled state on the same session.
    second = _served_form(_flag_document(False, True))
    _deploy(appconfig, app_id, env_id, profile_id, strategy_id, versions[1], wait_s)
    (content_type, served), _ = _poll_until(appconfigdata, token, second, wait_s)
    assert content_type == "application/json", f"toggled flag data served as {content_type!r}"
    assert served == second, f"toggled deployment served {served!r}, expected {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
