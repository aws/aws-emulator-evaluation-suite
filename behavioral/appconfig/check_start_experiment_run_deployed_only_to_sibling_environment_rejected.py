"""start-experiment-run-deployed-only-to-sibling-environment-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-experiment-run-deployed-only-to-sibling-environment-rejected"
GROUP = "error-semantics"
SERVICES = ["appconfig"]

_NOT_FOUND = ("ResourceNotFoundException",)
_TAGGED = {"sim2real": "start-sibling-environment"}
_APPCONFIG_ID = re.compile(r"[a-z0-9]{4,7}")


def _minted(value, what: str) -> str:
    """``value`` after checking it is a 4-7 character lowercase AppConfig id."""
    assert isinstance(value, str) and _APPCONFIG_ID.fullmatch(value), (
        f"{what} came back as {value!r}, not a 4-7 character lowercase id"
    )
    return value


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()`` and lets only the listed not-found codes pass."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(call):
    """``(code, message)`` from the refused ``call``; acceptance is itself a failure."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused, it returned {reply!r}")


def _settle(read, good, subject: str, budget_s: float = 120.0):
    """Re-read ``subject`` until ``good`` holds, or raise with the last reading."""
    deadline = time.monotonic() + budget_s
    seen = read()
    while not good(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{subject} was still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)
        seen = read()
    return seen


def _runs(appconfig, app_id: str, def_id: str) -> list:
    """Run numbers under one definition, following every page."""
    found, token = [], None
    while True:
        page = appconfig.list_experiment_runs(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id,
            **({"NextToken": token} if token else {}),
        )
        found.extend(entry["Run"] for entry in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return found


def _halt_run(appconfig, app_id: str, def_id: str, run_no: int) -> None:
    """Stop a run that is still RUNNING."""
    try:
        current = appconfig.get_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _NOT_FOUND:
            return
        raise
    if current == "RUNNING":
        appconfig.stop_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A profile deployed only to a sibling environment does not satisfy StartExperimentRun for a
    definition targeting another environment: BadRequestException names that environment and no
    run starts; deploying the profile there lets the identical start begin a RUNNING run.
    """
    appconfig = ctx.client("appconfig")
    flag = "newcart"

    app_id = _minted(appconfig.create_application(
        Name=ctx.unique_name("sim2real-sibling-"), Tags=_TAGGED
    )["Id"], "application")
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id), *_NOT_FOUND))

    environments = {}
    for role in ("beta", "gamma"):
        eid = _minted(appconfig.create_environment(
            ApplicationId=app_id, Name=ctx.unique_name(f"sim2real-{role}-"), Tags=_TAGGED
        )["Id"], f"{role} environment")
        environments[role] = eid
        ctx.on_cleanup(_teardown(
            lambda e=eid: appconfig.delete_environment(ApplicationId=app_id, EnvironmentId=e),
            *_NOT_FOUND,
        ))
    deployed_env, target_env = environments["beta"], environments["gamma"]
    assert deployed_env != target_env, "two created environments answered the same id"

    profile_id = _minted(appconfig.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-ff-"), LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=_TAGGED,
    )["Id"], "configuration profile")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=profile_id
        ),
        *_NOT_FOUND,
    ))

    flags = {"values": {flag: {"enabled": False}}, "flags": {flag: {"name": flag}}, "version": "1"}
    version = appconfig.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id,
        Content=json.dumps(flags).encode(), ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version
        ),
        *_NOT_FOUND,
    ))

    strategy_id = appconfig.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-flash-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, GrowthType="LINEAR",
        ReplicateTo="NONE", Tags=_TAGGED,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id), *_NOT_FOUND
    ))

    def deploy_to(env_id: str) -> None:
        appconfig.start_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
            ConfigurationProfileId=profile_id, ConfigurationVersion=str(version),
        )
        _settle(
            lambda: appconfig.get_environment(ApplicationId=app_id, EnvironmentId=env_id)["State"],
            lambda s: s == "ReadyForDeployment",
            f"environment state after deploying to {env_id}",
        )

    deploy_to(deployed_env)

    def_id = _minted(appconfig.create_experiment_definition(
        ApplicationIdentifier=app_id, Name=ctx.unique_name("sim2real-split-"),
        ConfigurationProfileIdentifier=profile_id, EnvironmentIdentifier=target_env, FlagKey=flag,
        Control={"Weight": 75.0, "FlagValue": {"Enabled": False}},
        Treatments=[{"Weight": 25.0, "FlagValue": {"Enabled": True}}],
        AudienceRule="true", Tags=_TAGGED,
    )["Id"], "experiment definition")
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_experiment_definition(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id,
            DeleteType="DESTROY",
        ),
        *_NOT_FOUND,
    ))

    code, message = _denial(lambda: appconfig.start_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id
    ))
    # AWS words the profile in this message as the literal "null", not the profile id.
    assert (code, message) == (
        "BadRequestException",
        f"There must be an existing deployment for configuration profile null in environment "
        f"{target_env} in order to create an experiment run.",
    ), f"start with the profile deployed only to the sibling answered {code!r}: {message!r}"

    assert _runs(appconfig, app_id, def_id) == [], "the refused start left a run behind"
    status = appconfig.get_experiment_definition(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id
    )["Status"]
    assert status == "IDLE", f"definition read {status!r} after the refused start"

    deploy_to(target_env)

    accepted = appconfig.start_experiment_run(
        ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id
    )
    run_no = accepted["Run"]
    assert isinstance(run_no, int) and run_no >= 1, f"accepted start answered run {run_no!r}"
    ctx.on_cleanup(lambda: _halt_run(appconfig, app_id, def_id, run_no))
    assert accepted["Status"] == "RUNNING", f"accepted start answered {accepted['Status']!r}"

    live = _settle(
        lambda: appconfig.get_experiment_run(
            ApplicationIdentifier=app_id, ExperimentDefinitionIdentifier=def_id, Run=run_no
        )["Status"],
        lambda s: s == "RUNNING",
        "run status after the accepted start",
    )
    assert live == "RUNNING", f"run read back {live!r} after the accepted start"
    listed = _settle(
        lambda: _runs(appconfig, app_id, def_id),
        lambda nums: nums == [run_no],
        "runs listed under the definition",
    )
    assert listed == [run_no], f"definition lists {listed!r}, expected only run {run_no!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
