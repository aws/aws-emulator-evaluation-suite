"""stop-experiment-run-through-foreign-application-not-found-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-experiment-run-through-foreign-application-not-found-rejected"
GROUP = "error-semantics"
SERVICES = ["appconfig"]

_MISSING = ("ResourceNotFoundException",)
_LABEL = {"sim2real": "stop-foreign-application"}
_SHORT_ID = re.compile(r"[a-z0-9]{4,7}")


def _short_id(value, kind: str) -> str:
    """The value, once it has AppConfig's short lowercase id form."""
    assert isinstance(value, str) and _SHORT_ID.fullmatch(value), (
        f"{kind} id {value!r} is not 4-7 lowercase letters or digits"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """``(code, message)`` of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _until(read, ok, what: str, budget_s: float = 120.0):
    """Read until ``ok(value)``; raise with the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not ok(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still read {value!r} after {budget_s:.0f}s")
        time.sleep(2)
        value = read()
    return value


def _env_state(appconfig, app_id: str, env_id: str) -> str:
    return appconfig.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"]


def _stop_if_running(appconfig, app_id: str, def_id: str, run_no: int) -> None:
    """End the run when it is still RUNNING, so its definition can be destroyed."""
    try:
        status = appconfig.get_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _MISSING:
            return
        raise
    if status == "RUNNING":
        appconfig.stop_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopExperimentRun that names a live run under an application the definition does not belong
    to is refused with ResourceNotFoundException naming that application; the run stays RUNNING
    and the same stop through its own application ends it.
    """
    appconfig = ctx.client("appconfig")
    flag = "promo"

    owner = _short_id(appconfig.create_application(
        Name=ctx.unique_name("sim2real-own-"), Tags=_LABEL
    )["Id"], "owning application")
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=owner), *_MISSING))

    stranger = _short_id(appconfig.create_application(
        Name=ctx.unique_name("sim2real-other-"), Tags=_LABEL
    )["Id"], "second application")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_application(ApplicationId=stranger), *_MISSING
    ))
    assert stranger != owner, "two created applications answered the same id"

    env_id = _short_id(appconfig.create_environment(
        ApplicationId=owner, Name=ctx.unique_name("sim2real-stage-"), Tags=_LABEL
    )["Id"], "environment")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_environment(ApplicationId=owner, EnvironmentId=env_id), *_MISSING
    ))

    profile_id = _short_id(appconfig.create_configuration_profile(
        ApplicationId=owner, Name=ctx.unique_name("sim2real-flags-"), LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=_LABEL,
    )["Id"], "configuration profile")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_configuration_profile(
            ApplicationId=owner, ConfigurationProfileId=profile_id
        ),
        *_MISSING,
    ))

    document = {"version": "1", "flags": {flag: {"name": flag}}, "values": {flag: {"enabled": False}}}
    version = appconfig.create_hosted_configuration_version(
        ApplicationId=owner, ConfigurationProfileId=profile_id,
        Content=json.dumps(document).encode(), ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_hosted_configuration_version(
            ApplicationId=owner, ConfigurationProfileId=profile_id, VersionNumber=version
        ),
        *_MISSING,
    ))

    strategy_id = appconfig.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-instant-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, GrowthType="LINEAR",
        ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id), *_MISSING
    ))

    appconfig.start_deployment(
        ApplicationId=owner, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id, ConfigurationVersion=str(version),
    )
    _until(lambda: _env_state(appconfig, owner, env_id), lambda s: s == "ReadyForDeployment",
           "environment after the first deployment")

    def_id = _short_id(appconfig.create_experiment_definition(
        ApplicationIdentifier=owner, Name=ctx.unique_name("sim2real-ab-"),
        ConfigurationProfileIdentifier=profile_id, EnvironmentIdentifier=env_id, FlagKey=flag,
        Control={"Weight": 60.0, "FlagValue": {"Enabled": False}},
        Treatments=[{"Weight": 40.0, "FlagValue": {"Enabled": True}}],
        AudienceRule="true", Tags=_LABEL,
    )["Id"], "experiment definition")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_experiment_definition(
            ApplicationIdentifier=owner, ExperimentDefinitionIdentifier=def_id,
            DeleteType="DESTROY",
        ),
        *_MISSING,
    ))

    started = appconfig.start_experiment_run(
        ApplicationIdentifier=owner, ExperimentDefinitionIdentifier=def_id
    )
    run_no = started["Run"]
    assert isinstance(run_no, int) and run_no >= 1, f"started run number is {run_no!r}"
    ctx.on_cleanup(lambda: _stop_if_running(appconfig, owner, def_id, run_no))
    _until(lambda: _env_state(appconfig, owner, env_id), lambda s: s == "ReadyForDeployment",
           "environment after the run started")

    code, message = _refused(lambda: appconfig.stop_experiment_run(
        ApplicationIdentifier=stranger, ExperimentDefinitionIdentifier=def_id, Run=run_no
    ))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Experiment Definition with Application Identifier {stranger} and Experiment Definition "
        f"Identifier {def_id} could not be found for account {ctx.account}.",
    ), f"stop through the second application answered {code!r}: {message!r}"

    held = appconfig.get_experiment_run(
        ApplicationIdentifier=owner, ExperimentDefinitionIdentifier=def_id, Run=run_no
    )
    assert held["Status"] == "RUNNING", f"run read {held['Status']!r} after the refused stop"
    assert "EndedAt" not in held, f"refused stop stamped EndedAt {held.get('EndedAt')!r}"

    stopped = appconfig.stop_experiment_run(
        ApplicationIdentifier=owner, ExperimentDefinitionIdentifier=def_id, Run=run_no
    )
    assert (stopped["ApplicationId"], stopped["Run"]) == (owner, run_no), (
        f"stop through the owning application answered {stopped['ApplicationId']!r} run "
        f"{stopped['Run']!r}"
    )
    final = _until(
        lambda: appconfig.get_experiment_run(
            ApplicationIdentifier=owner, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )["Status"],
        lambda s: s == "DONE",
        "run status after the owning application's stop",
    )
    assert final == "DONE", f"run read back {final!r} after its own stop"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
