"""lambda-validator-without-appconfig-invoke-grant-deployment-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-validator-without-appconfig-invoke-grant-deployment-rejected"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]

# A validator that accepts anything: only the missing invoke grant can refuse the deployment.
_HANDLER = "def handler(event, context):\n    return {'accepted': event['configurationVersion']}\n"

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _function(ctx, iam, lam, logs) -> str:
    """An always-accepting validator function with no resource policy; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-agr-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("app.py", _HANDLER)
    fn = ctx.unique_name("sim2real-xsvc-agf-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=role_arn,
                Code={"ZipFile": blob.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _wait_complete(ac, app: str, env: str, number: int) -> dict:
    """Poll the deployment until it reaches a terminal state, and return it."""
    deadline = time.monotonic() + 180
    while True:
        dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after 180 s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment is refused while the profile's LAMBDA validator grants
    appconfig.amazonaws.com no invoke permission, creating no deployment; once that grant exists
    the same call deploys.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    ac = ctx.client("appconfig")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tagmap = {"sim2real": CHECK}

    fn_arn = _function(ctx, iam, lam, logs)

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-aga-"), Tags=tagmap)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    env = ac.create_environment(ApplicationId=app, Name="grant-env", Tags=tagmap)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app, EnvironmentId=env,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-ags-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, GrowthType="LINEAR",
        ReplicateTo="NONE", Tags=tagmap,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="grant-profile", LocationUri="hosted",
        Validators=[{"Type": "LAMBDA", "Content": fn_arn}], Tags=tagmap,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    version = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=b'{"mode": "on"}',
        ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=version),
        "ResourceNotFoundException"))

    def deploy():
        return ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
            ConfigurationProfileId=profile, ConfigurationVersion=str(version),
        )

    got = _refusal(deploy)
    denied = (
        f"Error when calling lambda function {fn_arn}. Access denied. Please supply "
        "appconfig.amazonaws.com with resource permissions to lambda function"
    )
    assert got == ("BadRequestException", denied), (
        f"StartDeployment with no invoke grant on the validator returned {got!r}"
    )
    listed = [d["DeploymentNumber"] for page in ac.get_paginator("list_deployments").paginate(
        ApplicationId=app, EnvironmentId=env) for d in page["Items"]]
    assert listed == [], f"the refused StartDeployment left deployments {listed!r}"

    lam.add_permission(
        FunctionName=fn_arn, StatementId="appconfig-validator", Action="lambda:InvokeFunction",
        Principal="appconfig.amazonaws.com", SourceAccount=ctx.account,
    )
    started = None
    for attempt in range(8):
        try:
            started = deploy()
            break
        except ClientError as exc:
            # The function's resource policy can take a moment to apply to AppConfig's invoke.
            err = exc.response["Error"]
            if (err["Code"] != "BadRequestException" or "Access denied" not in err["Message"]
                    or attempt == 7):
                raise
            time.sleep(min(2 ** attempt, 15))
    assert started["ConfigurationVersion"] == str(version), (
        f"the granted deployment reports version {started['ConfigurationVersion']!r}"
    )
    done = _wait_complete(ac, app, env, started["DeploymentNumber"])
    assert done["State"] == "COMPLETE", (
        f"the deployment validated by the granted function ended {done['State']!r}"
    )
    listed = [d["DeploymentNumber"] for page in ac.get_paginator("list_deployments").paginate(
        ApplicationId=app, EnvironmentId=env) for d in page["Items"]]
    assert listed == [started["DeploymentNumber"]], (
        f"after the grant the environment lists deployments {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
