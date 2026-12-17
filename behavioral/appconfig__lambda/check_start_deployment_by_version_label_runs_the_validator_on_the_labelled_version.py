"""start-deployment-by-version-label-runs-the-validator-on-the-labelled-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-deployment-by-version-label-runs-the-validator-on-the-labelled-version"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]

# The validator refuses content whose "hold" is true and echoes the version it was handed, so a
# relayed refusal shows both which bytes and which version identifier StartDeployment sent it.
_HANDLER = """
import base64
import json


def handler(event, context):
    doc = json.loads(base64.b64decode(event["content"]))
    if doc.get("hold"):
        raise ValueError("held:" + event["configurationVersion"])
    return {"passed": event["configurationVersion"]}
"""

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


def _validator(ctx, iam, lam, logs) -> str:
    """The hold-refusing validator, invocable by AppConfig in this account; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-vlr-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hold.py", _HANDLER)
    fn = ctx.unique_name("sim2real-xsvc-vlf-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="hold.handler", Role=role_arn,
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
    lam.add_permission(
        FunctionName=fn, StatementId="appconfig-validator", Action="lambda:InvokeFunction",
        Principal="appconfig.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _deployments(ac, app: str, env: str) -> list[int]:
    pages = ac.get_paginator("list_deployments").paginate(ApplicationId=app, EnvironmentId=env)
    return sorted(d["DeploymentNumber"] for page in pages for d in page["Items"])


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment naming a hosted version by its VersionLabel runs the LAMBDA validator on the
    labelled bytes and hands it the label as the version: the held label is refused with the
    function's error, and the cleared label deploys.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    Reference: https://docs.aws.amazon.com/appconfig/latest/APIReference/API_StartDeployment.html
    """
    ac = ctx.client("appconfig")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tagmap = {"sim2real": CHECK}

    fn_arn = _validator(ctx, iam, lam, logs)

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-vla-"), Tags=tagmap)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    env = ac.create_environment(ApplicationId=app, Name="label-env", Tags=tagmap)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app, EnvironmentId=env,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-vls-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, GrowthType="LINEAR",
        ReplicateTo="NONE", Tags=tagmap,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="label-profile", LocationUri="hosted",
        Validators=[{"Type": "LAMBDA", "Content": fn_arn}], Tags=tagmap,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))

    numbers = {}
    for label, hold in (("cleared", False), ("on-hold", True)):
        numbers[label] = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionLabel=label,
            Content=json.dumps({"hold": hold, "label": label}).encode(),
            ContentType="application/json",
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda n=numbers[label]: ac.delete_hosted_configuration_version(
                ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=n),
            "ResourceNotFoundException"))

    def deploy(version: str):
        return ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
            ConfigurationProfileId=profile, ConfigurationVersion=version,
        )

    got = None
    for attempt in range(8):
        got = _refusal(lambda: deploy("on-hold"))
        # The function's resource policy can take a moment to apply to AppConfig's invoke.
        if "Access denied" not in got[1] or attempt == 7:
            break
        time.sleep(min(2 ** attempt, 15))
    # The relayed payload carries the invocation's request id and stack trace, which vary per
    # call; its fixed head and the function's own error type and message are graded exactly.
    head, sep, raw = got[1].partition("Payload: ")
    assert sep, f"the refusal relays no function payload: {got!r}"
    payload = json.loads(raw)
    seen = (got[0], head + sep, payload.get("errorType"), payload.get("errorMessage"))
    assert seen == (
        "BadRequestException", "Function Error: Unhandled, Log Result: null, Payload: ",
        "ValueError", "held:on-hold",
    ), f"deploying the on-hold label returned {got!r}"
    assert _deployments(ac, app, env) == [], (
        f"the refused label deployment left deployments {_deployments(ac, app, env)!r}"
    )

    started = deploy("cleared")
    number = started["DeploymentNumber"]
    deadline = time.monotonic() + 180
    while True:
        dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the cleared deployment is still {dep['State']!r} after 180 s")
        time.sleep(2)
    summary = (dep["State"], dep["ConfigurationVersion"], dep.get("VersionLabel"))
    assert summary == ("COMPLETE", str(numbers["cleared"]), "cleared"), (
        f"the deployment of the cleared label reads back as {summary!r}"
    )
    assert _deployments(ac, app, env) == [number], (
        f"the environment lists deployments {_deployments(ac, app, env)!r}, expected [{number}]"
    )
    stored = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=numbers["cleared"])
    content = json.loads(stored["Content"].read())
    assert content == {"hold": False, "label": "cleared"}, (
        f"the deployed version's content reads back as {content!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
