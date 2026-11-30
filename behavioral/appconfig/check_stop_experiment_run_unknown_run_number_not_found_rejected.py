"""stop-experiment-run-unknown-run-number-not-found-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-experiment-run-unknown-run-number-not-found-rejected"
GROUP = "experiments"
SERVICES = ["appconfig"]

_TAG = {"sim2real": "stop-experiment-run-unknown-run"}
_GONE = ("ResourceNotFoundException",)
_ID_SHAPE = re.compile(r"[a-z0-9]{4,7}")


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
    """StopExperimentRun naming a run number the definition never started is refused with
    ResourceNotFoundException, and the definition's live run stays RUNNING until it is
    stopped by its own number.
    """
    appconfig = ctx.client("appconfig")
    flag = "banner"

    app_id = _id(
        appconfig.create_application(Name=ctx.unique_name("sim2real-xrun-"), Tags=_TAG)["Id"],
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

    version = appconfig.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id,
        Content=_flags(flag, False), ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version
        ),
        *_GONE,
    ))

    strategy_id = appconfig.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-now-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, GrowthType="LINEAR",
        ReplicateTo="NONE", Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id), *_GONE
    ))

    appconfig.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id, ConfigurationVersion=str(version),
    )
    _wait_for(
        lambda: appconfig.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"],
        lambda s: s == "ReadyForDeployment",
        "environment after the deployment",
    )

    def_id = _id(appconfig.create_experiment_definition(
        ApplicationIdentifier=app_id, Name=ctx.unique_name("sim2real-exp-"),
        ConfigurationProfileIdentifier=profile_id, EnvironmentIdentifier=env_id, FlagKey=flag,
        Treatments=[{"Weight": 30.0, "FlagValue": {"Enabled": True}}],
        Control={"Weight": 70.0, "FlagValue": {"Enabled": False}},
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

    absent = run_no + 1
    code, message = _refusal(lambda: appconfig.stop_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=absent
    ))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Experiment run {absent} not found for experiment definition {def_id} "
        f"in application {app_id} for account {ctx.account}.",
    ), f"stop of run {absent} answered {code!r}: {message!r}"

    held = appconfig.get_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
    )
    assert held["Status"] == "RUNNING", f"live run read {held['Status']!r} after the refusal"
    assert "EndedAt" not in held, f"refusal stamped EndedAt {held.get('EndedAt')!r} on the live run"

    stopped = appconfig.stop_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
    )
    assert stopped["Run"] == run_no, f"stop answered run {stopped['Run']!r}, expected {run_no!r}"
    assert stopped["Status"] == "DONE", f"stop of the live run answered {stopped['Status']!r}"
    final = _wait_for(
        lambda: appconfig.get_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )["Status"],
        lambda s: s == "DONE",
        "live run status after its own stop",
    )
    assert final == "DONE", f"live run read back {final!r} after its own stop"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
