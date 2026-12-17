"""flag-attribute-types-served-as-typed-json."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flag-attribute-types-served-as-typed-json"
GROUP = "feature-flags"
SERVICES = ["appconfigdata"]

_LABEL = {"sim2real": "appconfigdata-attribute-types"}
_GONE = ("ResourceNotFoundException",)
_ID = re.compile(r"[a-z0-9]{4,7}")  # the model's Id pattern
_TOKEN = re.compile(r"\S{1,8192}")  # the model's Token pattern

# One value per documented attribute type: string, number, boolean, string array, number array.
_VALUES = {
    "tier": "gold",
    "ratio": 2.5,
    "beta": False,
    "regions": ["north", "south"],
    "steps": [1, 4, 9],
}
_TYPES = {
    "tier": {"type": "string"},
    "ratio": {"type": "number"},
    "beta": {"type": "boolean"},
    "regions": {"type": "array", "elements": {"type": "string"}},
    "steps": {"type": "array", "elements": {"type": "number"}},
}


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


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An enabled flag's string, number, boolean, string-array and number-array attributes are served
    with their JSON types intact, and a flag with no attributes is served as only its enabled state.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-feature-flags.html
    """
    cfg = ctx.client("appconfig")
    data = ctx.client("appconfigdata")

    app = cfg.create_application(Name=ctx.unique_name("sim2real-acdtype-"), Tags=_LABEL)["Id"]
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
        Name=ctx.unique_name("sim2real-acdtype-now-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    assert _ID.fullmatch(strategy or ""), f"CreateDeploymentStrategy returned Id {strategy!r}"
    ctx.on_cleanup(_teardown(lambda: cfg.delete_deployment_strategy(DeploymentStrategyId=strategy), *_GONE))

    document = {
        "version": "1",
        "flags": {
            "rollout": {
                "name": "rollout",
                "description": "typed attributes",
                "attributes": {key: {"constraints": spec} for key, spec in _TYPES.items()},
            },
            "plain": {"name": "plain"},
        },
        "values": {"rollout": {"enabled": True, **_VALUES}, "plain": {"enabled": True}},
    }
    version = cfg.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, Content=json.dumps(document).encode(),
        ContentType="application/json",
    )["VersionNumber"]
    assert isinstance(version, int) and version >= 1, f"CreateHostedConfigurationVersion returned VersionNumber {version!r}"
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_hosted_configuration_version(ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=version),
        *_GONE,
    ))
    number = cfg.start_deployment(
        ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof, ConfigurationVersion=str(version), Tags=_LABEL,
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
    assert resp["ContentType"] == "application/json", f"flags served as {resp['ContentType']!r}"
    served = json.loads(resp["Configuration"].read())
    assert served == {"rollout": {"enabled": True, **_VALUES}, "plain": {"enabled": True}}, (
        f"typed flags served as {served!r}"
    )
    # Equality alone treats False as 0 and 2.5 as a float only by value; pin each JSON type.
    kinds = {key: type(served["rollout"][key]).__name__ for key in _VALUES}
    assert kinds == {"tier": "str", "ratio": "float", "beta": "bool", "regions": "list", "steps": "list"}, (
        f"served attribute types were {kinds!r}"
    )
    element_kinds = {key: sorted({type(v).__name__ for v in served["rollout"][key]}) for key in ("regions", "steps")}
    assert element_kinds == {"regions": ["str"], "steps": ["int"]}, f"array element types were {element_kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
