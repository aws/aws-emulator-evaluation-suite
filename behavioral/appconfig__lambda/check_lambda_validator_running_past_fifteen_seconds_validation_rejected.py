"""lambda-validator-running-past-fifteen-seconds-validation-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-validator-running-past-fifteen-seconds-validation-rejected"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]

# The validator sleeps for the number of seconds the configuration names, then accepts it, so the
# only difference between the two versions is how long the function runs.
_HANDLER = """
import base64
import json
import time


def handler(event, context):
    wait = json.loads(base64.b64decode(event["content"]))["pause_s"]
    time.sleep(wait)
    return {"slept": wait}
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


def _slow_validator(ctx, iam, lam, logs) -> str:
    """The sleeping validator with a 40 s function timeout, invocable by AppConfig; its ARN."""
    role = ctx.unique_name("sim2real-xsvc-slr-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("slow.py", _HANDLER)
    fn = ctx.unique_name("sim2real-xsvc-slf-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="slow.handler", Role=role_arn,
                Code={"ZipFile": blob.getvalue()}, Timeout=40, Tags={"sim2real": CHECK},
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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ValidateConfiguration refuses a version whose LAMBDA validator runs longer than AppConfig's
    15-second limit, though the function would accept it, while a 3-second run validates.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    ac = ctx.client("appconfig")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tagmap = {"sim2real": CHECK}

    fn_arn = _slow_validator(ctx, iam, lam, logs)

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-sla-"), Tags=tagmap)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="slow-profile", LocationUri="hosted",
        Validators=[{"Type": "LAMBDA", "Content": fn_arn}], Tags=tagmap,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))

    versions = {}
    for pause in (3, 20):
        number = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile,
            Content=json.dumps({"pause_s": pause}).encode(), ContentType="application/json",
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda n=number: ac.delete_hosted_configuration_version(
                ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=n),
            "ResourceNotFoundException"))
        versions[pause] = number

    def validate(number: int):
        return ac.validate_configuration(ApplicationId=app, ConfigurationProfileId=profile,
                                         ConfigurationVersion=str(number))

    quick = None
    for attempt in range(8):
        try:
            quick = validate(versions[3])
            break
        except ClientError as exc:
            # The function's resource policy can take a moment to apply to AppConfig's invoke.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    status = quick["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"validating the 3-second version answered HTTP {status}, not 204"

    got = _refusal(lambda: validate(versions[20]))
    overran = (
        f"Error when calling lambda function {fn_arn}. Execution did not complete before the "
        "validator timeout of 15000 milliseconds."
    )
    assert got == ("BadRequestException", overran), (
        f"validating the version whose validator runs 20 s returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
