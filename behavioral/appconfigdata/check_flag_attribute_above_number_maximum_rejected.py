"""flag-attribute-above-number-maximum-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flag-attribute-above-number-maximum-rejected"
GROUP = "feature-flags"
SERVICES = ["appconfigdata"]

_LABEL = {"sim2real": "appconfigdata-attribute-constraint"}
_GONE = ("ResourceNotFoundException",)
_ID = re.compile(r"[a-z0-9]{4,7}")  # the model's Id pattern
_TOKEN = re.compile(r"\S{1,8192}")  # the model's Token pattern
_CEILING = 10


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


def _refused_version(ctx, cfg, app, prof, content):
    """(code, message) refusing ``content`` as a new version; an accepted one is deleted, then raises."""
    try:
        made = cfg.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, Content=content, ContentType="application/json"
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(_teardown(
        lambda n=made["VersionNumber"]: cfg.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=n
        ),
        *_GONE,
    ))
    raise AssertionError(f"expected a refusal, the content was stored as version {made['VersionNumber']!r}")


def _discount_flags(percent):
    """An enabled flag whose number attribute ``percent`` is constrained to 0.._CEILING."""
    return json.dumps({
        "version": "1",
        "flags": {"discount": {"name": "discount", "attributes": {
            "percent": {"constraints": {"type": "number", "minimum": 0, "maximum": _CEILING}},
        }}},
        "values": {"discount": {"enabled": True, "percent": percent}},
    }).encode()


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A flag value one above its attribute's declared maximum is refused with BadRequestException and
    stored nowhere, while the value at the maximum is accepted and served unchanged to the session.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-feature-flags.html
    """
    cfg = ctx.client("appconfig")
    data = ctx.client("appconfigdata")

    app = cfg.create_application(Name=ctx.unique_name("sim2real-acdmax-"), Tags=_LABEL)["Id"]
    assert _ID.fullmatch(app or ""), f"CreateApplication returned Id {app!r}"
    ctx.on_cleanup(_teardown(lambda: cfg.delete_application(ApplicationId=app), *_GONE))
    env = cfg.create_environment(ApplicationId=app, Name="live", Tags=_LABEL)["Id"]
    assert _ID.fullmatch(env or ""), f"CreateEnvironment returned Id {env!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_environment(ApplicationId=app, EnvironmentId=env, DeletionProtectionCheck="BYPASS"),
        *_GONE,
    ))
    prof = cfg.create_configuration_profile(
        ApplicationId=app, Name="pricing", LocationUri="hosted", Type="AWS.AppConfig.FeatureFlags", Tags=_LABEL
    )["Id"]
    assert _ID.fullmatch(prof or ""), f"CreateConfigurationProfile returned Id {prof!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=prof, DeletionProtectionCheck="BYPASS"
        ),
        *_GONE,
    ))
    strategy = cfg.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-acdmax-now-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    assert _ID.fullmatch(strategy or ""), f"CreateDeploymentStrategy returned Id {strategy!r}"
    ctx.on_cleanup(_teardown(lambda: cfg.delete_deployment_strategy(DeploymentStrategyId=strategy), *_GONE))

    # Legal neighbour: the value at the maximum is accepted, deployed and served.
    at_limit = cfg.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, Content=_discount_flags(_CEILING), ContentType="application/json"
    )["VersionNumber"]
    assert isinstance(at_limit, int) and at_limit >= 1, f"CreateHostedConfigurationVersion returned VersionNumber {at_limit!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=at_limit
        ),
        *_GONE,
    ))
    number = cfg.start_deployment(
        ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof, ConfigurationVersion=str(at_limit), Tags=_LABEL,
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
    resp = data.get_latest_configuration(ConfigurationToken=token)
    served = json.loads(resp["Configuration"].read())
    token = resp["NextPollConfigurationToken"]
    assert _TOKEN.fullmatch(token or ""), "GetLatestConfiguration returned no well-formed NextPollConfigurationToken"
    assert served == {"discount": {"enabled": True, "percent": _CEILING}}, f"flags at the maximum served as {served!r}"

    got = _refused_version(ctx, cfg, app, prof, _discount_flags(_CEILING + 1))
    assert got == ("BadRequestException", "Error invoking extension AppConfig Feature Flags Helper: Invalid 'Content' data"), f"a value above the maximum answered {got!r}"

    pages = cfg.get_paginator("list_hosted_configuration_versions").paginate(
        ApplicationId=app, ConfigurationProfileId=prof
    )
    versions = sorted(v["VersionNumber"] for page in pages for v in page["Items"])
    assert versions == [at_limit], f"after the refusal the profile holds versions {versions!r}, expected [{at_limit}]"

    later = data.get_latest_configuration(ConfigurationToken=token)
    unchanged = later["Configuration"].read()
    assert unchanged == b"", f"the session reported new content after the refused version: {unchanged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
