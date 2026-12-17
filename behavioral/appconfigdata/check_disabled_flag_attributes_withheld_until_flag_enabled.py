"""disabled-flag-attributes-withheld-until-flag-enabled."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-flag-attributes-withheld-until-flag-enabled"
GROUP = "feature-flags"
SERVICES = ["appconfigdata"]

_LABEL = {"sim2real": "appconfigdata-flag-attributes"}
_GONE = ("ResourceNotFoundException",)
_ID = re.compile(r"[a-z0-9]{4,7}")  # the model's Id pattern
_TOKEN = re.compile(r"\S{1,8192}")  # the model's Token pattern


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


def _flag_document(banner_enabled):
    """Two flags declaring the same typed attributes; only ``banner``'s enabled state varies."""
    attrs = {"limit": {"constraints": {"type": "number"}}, "label": {"constraints": {"type": "string"}}}
    return json.dumps({
        "version": "1",
        "flags": {
            "checkout": {"name": "checkout", "attributes": attrs},
            "banner": {"name": "banner", "attributes": attrs},
        },
        "values": {
            "checkout": {"enabled": True, "limit": 3, "label": "fast"},
            "banner": {"enabled": banner_enabled, "limit": 9, "label": "wide"},
        },
    }).encode()


def _deploy(cfg, app, env, prof, strategy, version):
    """Deploy ``version`` and wait for the deployment to reach COMPLETE."""
    number = cfg.start_deployment(
        ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof, ConfigurationVersion=str(version), Tags=_LABEL,
    )["DeploymentNumber"]
    assert isinstance(number, int) and number >= 1, f"StartDeployment returned DeploymentNumber {number!r}"
    deadline = time.monotonic() + 180
    while True:
        state = cfg.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)["State"]
        if state == "COMPLETE":
            return
        assert state not in ("ROLLED_BACK", "REVERTED"), f"deployment {number} ended {state!r}, expected COMPLETE"
        assert time.monotonic() < deadline, f"deployment {number} still {state!r} after 180 s"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A disabled feature flag is served as only {"enabled": false}, its stored attributes withheld,
    and the same session receives those attributes once a version enabling the flag is deployed.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-feature-flags.html
    """
    cfg = ctx.client("appconfig")
    data = ctx.client("appconfigdata")

    app = cfg.create_application(Name=ctx.unique_name("sim2real-acdflag-"), Tags=_LABEL)["Id"]
    assert _ID.fullmatch(app or ""), f"CreateApplication returned Id {app!r}"
    ctx.on_cleanup(_teardown(lambda: cfg.delete_application(ApplicationId=app), *_GONE))
    env = cfg.create_environment(ApplicationId=app, Name="live", Tags=_LABEL)["Id"]
    assert _ID.fullmatch(env or ""), f"CreateEnvironment returned Id {env!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_environment(ApplicationId=app, EnvironmentId=env, DeletionProtectionCheck="BYPASS"),
        *_GONE,
    ))
    prof = cfg.create_configuration_profile(
        ApplicationId=app, Name="toggles", LocationUri="hosted", Type="AWS.AppConfig.FeatureFlags", Tags=_LABEL
    )["Id"]
    assert _ID.fullmatch(prof or ""), f"CreateConfigurationProfile returned Id {prof!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=prof, DeletionProtectionCheck="BYPASS"
        ),
        *_GONE,
    ))
    strategy = cfg.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-acdflag-now-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    assert _ID.fullmatch(strategy or ""), f"CreateDeploymentStrategy returned Id {strategy!r}"
    ctx.on_cleanup(_teardown(lambda: cfg.delete_deployment_strategy(DeploymentStrategyId=strategy), *_GONE))

    first = cfg.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, Content=_flag_document(False), ContentType="application/json"
    )["VersionNumber"]
    assert isinstance(first, int) and first >= 1, f"the first version number was {first!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_hosted_configuration_version(ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=first),
        *_GONE,
    ))
    _deploy(cfg, app, env, prof, strategy, first)

    token = data.start_configuration_session(
        ApplicationIdentifier=app, EnvironmentIdentifier=env, ConfigurationProfileIdentifier=prof
    )["InitialConfigurationToken"]
    assert _TOKEN.fullmatch(token or ""), "StartConfigurationSession returned no well-formed InitialConfigurationToken"
    resp = data.get_latest_configuration(ConfigurationToken=token)
    served = json.loads(resp["Configuration"].read())
    token = resp["NextPollConfigurationToken"]
    assert _TOKEN.fullmatch(token or ""), "GetLatestConfiguration returned no well-formed NextPollConfigurationToken"
    assert served == {"checkout": {"enabled": True, "limit": 3, "label": "fast"}, "banner": {"enabled": False}}, (
        f"with banner disabled the session served {served!r}"
    )

    # The stored version still holds the withheld values: only the served view drops them.
    stored = json.loads(cfg.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=first
    )["Content"].read())
    kept = {key: stored["values"]["banner"].get(key) for key in ("enabled", "limit", "label")}
    assert kept == {"enabled": False, "limit": 9, "label": "wide"}, f"stored banner values were {kept!r}"

    second = cfg.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, Content=_flag_document(True), ContentType="application/json"
    )["VersionNumber"]
    assert isinstance(second, int) and second > first, f"the second version number was {second!r} after {first!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_hosted_configuration_version(ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=second),
        *_GONE,
    ))
    _deploy(cfg, app, env, prof, strategy, second)

    # The session picks up the new deployment on a later poll; an empty body means no change yet.
    deadline = time.monotonic() + 120
    while True:
        resp = data.get_latest_configuration(ConfigurationToken=token)
        token = resp["NextPollConfigurationToken"]
        assert _TOKEN.fullmatch(token or ""), "GetLatestConfiguration returned no well-formed NextPollConfigurationToken"
        body = resp["Configuration"].read()
        if body:
            break
        assert time.monotonic() < deadline, "no poll returned the enabling version within 120 s"
        time.sleep(2)
    updated = json.loads(body)
    assert updated == {
        "checkout": {"enabled": True, "limit": 3, "label": "fast"},
        "banner": {"enabled": True, "limit": 9, "label": "wide"},
    }, f"after enabling banner the session served {updated!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
