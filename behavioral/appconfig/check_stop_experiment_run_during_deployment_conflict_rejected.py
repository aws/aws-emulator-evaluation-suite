"""stop-experiment-run-during-deployment-conflict-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-experiment-run-during-deployment-conflict-rejected"
GROUP = "experiments"
SERVICES = ["appconfig"]

_TAG = {"sim2real": "stop-experiment-run-during-deployment"}
_GONE = ("ResourceNotFoundException",)
_ID_SHAPE = re.compile(r"[a-z0-9]{4,7}")
_INNER_REQUEST_ID = re.compile(
    r".* \(Service: AmazonAppConfig; .*Request ID: "
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}); Proxy: null\)"
)


def _id(value, what: str) -> str:
    """``value`` once it has the service's 4-7 character lowercase id shape."""
    assert isinstance(value, str) and _ID_SHAPE.fullmatch(value), (
        f"{what} id is not 4-7 lowercase letters and digits ({type(value).__name__})"
    )
    return value


def _ordinal(value, what: str) -> int:
    """``value`` once it is an integer of at least 1."""
    assert isinstance(value, int) and not isinstance(value, bool) and value >= 1, (
        f"{what} is {value!r}, not an integer of at least 1"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_for(read, done, what: str, budget_s: float = 150.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _flags(key: str, enabled: bool) -> bytes:
    doc = {"flags": {key: {"name": key}}, "values": {key: {"enabled": enabled}}, "version": "1"}
    return json.dumps(doc).encode()


def _halt_deployment(appconfig, app_id: str, env_id: str, number: int) -> None:
    """Stop the deployment if it is still rolling out, then wait for the environment to settle."""
    state = appconfig.get_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number
    )["State"]
    if state in ("DEPLOYING", "BAKING", "VALIDATING"):
        appconfig.stop_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
    _wait_for(
        lambda: appconfig.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"],
        lambda s: s in ("ReadyForDeployment", "RolledBack"),
        "environment after halting the rollout",
    )


def _end_run(appconfig, app_id: str, def_id: str, number: int) -> None:
    """Stop the run if it is still RUNNING."""
    status = appconfig.get_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=number
    )["Status"]
    if status == "RUNNING":
        appconfig.stop_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=number
        )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a deployment rolls out to its environment, stopping that environment's experiment
    run is refused with ConflictException and the run stays RUNNING; once the rollout is
    halted the same stop succeeds and the run reads back DONE.
    """
    appconfig = ctx.client("appconfig")
    flag = "checkout"

    app_id = _id(
        appconfig.create_application(Name=ctx.unique_name("sim2real-xstop-"), Tags=_TAG)["Id"],
        "application",
    )
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id), *_GONE))

    env_id = _id(appconfig.create_environment(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-env-"), Tags=_TAG
    )["Id"], "environment")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_environment(ApplicationId=app_id, EnvironmentId=env_id), *_GONE
    ))

    profile_id = _id(appconfig.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-ff-"), LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=_TAG,
    )["Id"], "configuration profile")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=profile_id
        ),
        *_GONE,
    ))

    versions = []
    for enabled in (False, True):
        number = appconfig.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id,
            Content=_flags(flag, enabled), ContentType="application/json",
        )["VersionNumber"]
        versions.append(number)
        ctx.on_cleanup(_teardown(
            lambda n=number: appconfig.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=n
            ),
            *_GONE,
        ))

    strategies = {}
    for label, minutes, growth in (("now", 0, 100.0), ("slow", 20, 10.0)):
        sid = appconfig.create_deployment_strategy(
            Name=ctx.unique_name(f"sim2real-{label}-"), DeploymentDurationInMinutes=minutes,
            FinalBakeTimeInMinutes=0, GrowthFactor=growth, GrowthType="LINEAR",
            ReplicateTo="NONE", Tags=_TAG,
        )["Id"]
        strategies[label] = sid
        ctx.on_cleanup(_teardown(
            lambda s=sid: appconfig.delete_deployment_strategy(DeploymentStrategyId=s), *_GONE
        ))

    first = _ordinal(appconfig.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategies["now"],
        ConfigurationProfileId=profile_id, ConfigurationVersion=str(versions[0]),
    )["DeploymentNumber"], "immediate deployment number")
    ctx.on_cleanup(lambda: _halt_deployment(appconfig, app_id, env_id, first))
    _wait_for(
        lambda: appconfig.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"],
        lambda s: s == "ReadyForDeployment",
        "environment after the immediate deployment",
    )

    def_id = _id(appconfig.create_experiment_definition(
        ApplicationIdentifier=app_id, Name=ctx.unique_name("sim2real-exp-"),
        ConfigurationProfileIdentifier=profile_id, EnvironmentIdentifier=env_id, FlagKey=flag,
        Treatments=[{"Weight": 50.0, "FlagValue": {"Enabled": True}}],
        Control={"Weight": 50.0, "FlagValue": {"Enabled": False}},
        AudienceRule="true", Tags=_TAG,
    )["Id"], "experiment definition")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_experiment_definition(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, DeleteType="DESTROY"
        ),
        *_GONE,
    ))

    run_no = _ordinal(appconfig.start_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id
    )["Run"], "started run number")
    ctx.on_cleanup(lambda: _end_run(appconfig, app_id, def_id, run_no))
    _wait_for(
        lambda: appconfig.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"],
        lambda s: s == "ReadyForDeployment",
        "environment after the run started",
    )

    rollout = _ordinal(appconfig.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategies["slow"],
        ConfigurationProfileId=profile_id, ConfigurationVersion=str(versions[1]),
    )["DeploymentNumber"], "rollout deployment number")
    ctx.on_cleanup(lambda: _halt_deployment(appconfig, app_id, env_id, rollout))

    code, message = _refusal(lambda: appconfig.stop_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
    ))
    # The message closes with the service's internal call summary, whose request id is its own
    # per-call UUID rather than the response's; every other character is graded.
    inner = _INNER_REQUEST_ID.fullmatch(message)
    assert inner, f"conflict message {message!r} has no internal call summary with a UUID"
    request_id = inner.group(1)
    assert (code, message) == (
        "ConflictException",
        f"Environment {env_id} currently has a state of DEPLOYING. "
        "The current deployment must finish before a new deployment can be started. "
        "(Service: AmazonAppConfig; Status Code: 409; Error Code: ConflictException; "
        f"Request ID: {request_id}; Proxy: null)",
    ), f"stop during a rollout answered {code!r}: {message!r}"

    held = appconfig.get_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
    )
    assert held["Status"] == "RUNNING", f"refused stop left the run {held['Status']!r}, not RUNNING"
    assert "EndedAt" not in held, f"refused stop stamped EndedAt {held.get('EndedAt')!r}"

    _halt_deployment(appconfig, app_id, env_id, rollout)

    stopped = appconfig.stop_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
    )
    assert stopped["Status"] == "DONE", f"stop after the halt answered {stopped['Status']!r}"
    final = _wait_for(
        lambda: appconfig.get_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )["Status"],
        lambda s: s == "DONE",
        "run status after the accepted stop",
    )
    assert final == "DONE", f"run read back {final!r} after the accepted stop"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
