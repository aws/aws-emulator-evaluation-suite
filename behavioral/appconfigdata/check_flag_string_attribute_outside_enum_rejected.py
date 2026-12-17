"""flag-string-attribute-outside-enum-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flag-string-attribute-outside-enum-rejected"
GROUP = "feature-flags"
SERVICES = ["appconfigdata"]

_LABEL = {"sim2real": "appconfigdata-attribute-enum"}
_GONE = ("ResourceNotFoundException",)
_ID = re.compile(r"[a-z0-9]{4,7}")  # the model's Id pattern
_TOKEN = re.compile(r"\S{1,8192}")  # the model's Token pattern
_COLOURS = ["amber", "teal"]


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo`` and raises unless the error is one of ``not_found``."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _theme(colour):
    """An enabled flag ``theme`` whose string attribute ``colour`` must be one of _COLOURS."""
    return json.dumps({
        "version": "1",
        "flags": {"theme": {"name": "theme", "attributes": {
            "colour": {"constraints": {"type": "string", "enum": _COLOURS}},
        }}},
        "values": {"theme": {"enabled": True, "colour": colour}},
    }).encode()


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A string flag attribute set to a value outside its enum constraint is refused with
    BadRequestException and never stored; the session keeps serving the version with an allowed value.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-feature-flags.html
    """
    cfg = ctx.client("appconfig")
    data = ctx.client("appconfigdata")

    app = cfg.create_application(Name=ctx.unique_name("sim2real-acdenum-"), Tags=_LABEL)["Id"]
    assert _ID.fullmatch(app or ""), f"CreateApplication returned Id {app!r}"
    ctx.on_cleanup(_teardown(lambda: cfg.delete_application(ApplicationId=app), *_GONE))
    env = cfg.create_environment(ApplicationId=app, Name="live", Tags=_LABEL)["Id"]
    assert _ID.fullmatch(env or ""), f"CreateEnvironment returned Id {env!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_environment(ApplicationId=app, EnvironmentId=env, DeletionProtectionCheck="BYPASS"),
        *_GONE,
    ))
    prof = cfg.create_configuration_profile(
        ApplicationId=app, Name="look", LocationUri="hosted", Type="AWS.AppConfig.FeatureFlags", Tags=_LABEL
    )["Id"]
    assert _ID.fullmatch(prof or ""), f"CreateConfigurationProfile returned Id {prof!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=prof, DeletionProtectionCheck="BYPASS"
        ),
        *_GONE,
    ))
    strategy = cfg.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-acdenum-now-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    assert _ID.fullmatch(strategy or ""), f"CreateDeploymentStrategy returned Id {strategy!r}"
    ctx.on_cleanup(_teardown(lambda: cfg.delete_deployment_strategy(DeploymentStrategyId=strategy), *_GONE))

    def _store(content):
        made = cfg.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, Content=content, ContentType="application/json"
        )["VersionNumber"]
        assert isinstance(made, int) and made >= 1, f"CreateHostedConfigurationVersion returned VersionNumber {made!r}"
        ctx.on_cleanup(_teardown(
            lambda n=made: cfg.delete_hosted_configuration_version(
                ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=n
            ),
            *_GONE,
        ))
        return made

    allowed = _store(_theme("teal"))
    number = cfg.start_deployment(
        ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof, ConfigurationVersion=str(allowed), Tags=_LABEL,
    )["DeploymentNumber"]
    assert isinstance(number, int) and number >= 1, f"StartDeployment returned DeploymentNumber {number!r}"
    deadline = time.monotonic() + 180
    while True:
        state = cfg.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)["State"]
        if state == "COMPLETE":
            break
        assert state not in ("ROLLED_BACK", "REVERTED"), f"deployment ended {state!r}, expected COMPLETE"
        assert time.monotonic() < deadline, f"deployment still {state!r} after 180 s"
        time.sleep(2)

    token = data.start_configuration_session(
        ApplicationIdentifier=app, EnvironmentIdentifier=env, ConfigurationProfileIdentifier=prof
    )["InitialConfigurationToken"]
    assert _TOKEN.fullmatch(token or ""), "StartConfigurationSession returned no well-formed InitialConfigurationToken"
    first = data.get_latest_configuration(ConfigurationToken=token)
    served = json.loads(first["Configuration"].read())
    token = first["NextPollConfigurationToken"]
    assert _TOKEN.fullmatch(token or ""), "GetLatestConfiguration returned no well-formed NextPollConfigurationToken"
    assert served == {"theme": {"enabled": True, "colour": "teal"}}, f"allowed colour served as {served!r}"

    # "Teal" differs from an allowed value only by case.
    try:
        stray = _store(_theme("Teal"))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"expected a refusal, the content was stored as version {stray!r}")
    assert got == ("BadRequestException", "Error invoking extension AppConfig Feature Flags Helper: Invalid 'Content' data"), f"a colour outside the enum answered {got!r}"

    pages = cfg.get_paginator("list_hosted_configuration_versions").paginate(
        ApplicationId=app, ConfigurationProfileId=prof
    )
    versions = sorted(v["VersionNumber"] for page in pages for v in page["Items"])
    assert versions == [allowed], f"after the refusal the profile holds versions {versions!r}, expected [{allowed}]"

    later = data.get_latest_configuration(ConfigurationToken=token)
    unchanged = later["Configuration"].read()
    assert unchanged == b"", f"the session reported new content after the refused version: {unchanged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
