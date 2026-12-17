"""start-experiment-run-before-any-deployment-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-experiment-run-before-any-deployment-rejected"
GROUP = "error-semantics"
SERVICES = ["appconfig"]

_GONE = ("ResourceNotFoundException",)
_MARK = {"sim2real": "start-before-deployment"}
_ID_FORM = re.compile(r"[a-z0-9]{4,7}")


def _checked_id(value, kind: str) -> str:
    """Return ``value`` once it has the 4-7 character lowercase id AppConfig mints."""
    assert isinstance(value, str) and _ID_FORM.fullmatch(value), (
        f"{kind} id {value!r} does not have AppConfig's short id form"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(call):
    """The ``(code, message)`` ``call`` is refused with; an accepted call fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call was accepted: {outcome!r}")


def _await(read, done, label: str, budget_s: float = 120.0):
    """Poll ``read`` until ``done`` holds; raise naming the last value past the budget."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)
        value = read()
    return value


def _run_numbers(appconfig, app_id: str, def_id: str) -> list:
    """Every run number the definition lists, across pages."""
    numbers, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = appconfig.list_experiment_runs(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, **extra
        )
        numbers.extend(item["Run"] for item in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return numbers


def _finish_run(appconfig, app_id: str, def_id: str, run_no: int) -> None:
    """Stop the run if it is still RUNNING."""
    try:
        status = appconfig.get_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE:
            return
        raise
    if status == "RUNNING":
        appconfig.stop_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartExperimentRun on a definition whose profile was never deployed to its environment is
    refused with BadRequestException and starts no run; once that profile is deployed there, the
    identical start begins a RUNNING run.
    """
    appconfig = ctx.client("appconfig")
    flag = "darkmode"

    app_id = _checked_id(appconfig.create_application(
        Name=ctx.unique_name("sim2real-nodeploy-"), Tags=_MARK
    )["Id"], "application")
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id), *_GONE))

    env_id = _checked_id(appconfig.create_environment(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-prod-"), Tags=_MARK
    )["Id"], "environment")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_environment(ApplicationId=app_id, EnvironmentId=env_id), *_GONE
    ))

    profile_id = _checked_id(appconfig.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-toggles-"), LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=_MARK,
    )["Id"], "configuration profile")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=profile_id
        ),
        *_GONE,
    ))

    body = {"flags": {flag: {"name": flag}}, "values": {flag: {"enabled": True}}, "version": "1"}
    version = appconfig.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id,
        Content=json.dumps(body).encode(), ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version
        ),
        *_GONE,
    ))

    def_id = _checked_id(appconfig.create_experiment_definition(
        ApplicationIdentifier=app_id, Name=ctx.unique_name("sim2real-trial-"),
        ConfigurationProfileIdentifier=profile_id, EnvironmentIdentifier=env_id, FlagKey=flag,
        Control={"Weight": 50.0, "FlagValue": {"Enabled": True}},
        Treatments=[{"Weight": 50.0, "FlagValue": {"Enabled": False}}],
        AudienceRule="true", Tags=_MARK,
    )["Id"], "experiment definition")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_experiment_definition(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id,
            DeleteType="DESTROY",
        ),
        *_GONE,
    ))

    code, message = _rejection(lambda: appconfig.start_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id
    ))
    # AWS words the profile in this message as the literal "null", not the profile id.
    assert (code, message) == (
        "BadRequestException",
        f"There must be an existing deployment for configuration profile null in environment "
        f"{env_id} in order to create an experiment run.",
    ), (
        f"start before any deployment answered {code!r}: {message!r}"
    )

    assert _run_numbers(appconfig, app_id, def_id) == [], "the refused start left a run listed"
    idle = appconfig.get_experiment_definition(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id
    )["Status"]
    assert idle == "IDLE", f"definition read {idle!r} after the refused start"

    strategy_id = appconfig.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-zero-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, GrowthType="LINEAR",
        ReplicateTo="NONE", Tags=_MARK,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id), *_GONE
    ))
    appconfig.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id, ConfigurationVersion=str(version),
    )
    _await(
        lambda: appconfig.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"],
        lambda s: s == "ReadyForDeployment",
        "environment after the deployment",
    )

    started = appconfig.start_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id
    )
    run_no = started["Run"]
    assert isinstance(run_no, int) and run_no >= 1, f"accepted start answered run {run_no!r}"
    ctx.on_cleanup(lambda: _finish_run(appconfig, app_id, def_id, run_no))
    assert started["Status"] == "RUNNING", f"accepted start answered {started['Status']!r}"

    listed = _await(
        lambda: _run_numbers(appconfig, app_id, def_id),
        lambda nums: nums == [run_no],
        "listed runs after the accepted start",
    )
    assert listed == [run_no], f"definition lists runs {listed!r}, expected only {run_no!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
