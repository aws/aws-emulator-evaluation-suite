"""validate-configuration-invokes-the-function-version-its-alias-validator-names."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "validate-configuration-invokes-the-function-version-its-alias-validator-names"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]

# Two builds of one validator: the strict build refuses every configuration with a fixed reason,
# the lenient build accepts. Which one AppConfig ran shows in ValidateConfiguration's answer.
_STRICT = (
    "def handler(event, context):\n"
    "    raise RuntimeError('strict build refuses ' + event['configurationVersion'])\n"
)
_LENIENT = "def handler(event, context):\n    return {'ok': True}\n"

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


def _zip(source: str) -> bytes:
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("gate.py", source)
    return blob.getvalue()


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A LAMBDA validator given an alias ARN runs the function version the alias points to, not
    $LATEST: the strict version's refusal is relayed until the alias moves to the lenient one.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    ac = ctx.client("appconfig")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tagmap = {"sim2real": CHECK}

    role = ctx.unique_name("sim2real-xsvc-alr-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-alf-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="gate.handler", Role=role_arn,
                Code={"ZipFile": _zip(_STRICT)}, Timeout=10, Tags=tagmap,
            )
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    waiter_cfg = {"Delay": 2, "MaxAttempts": 60}
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig=waiter_cfg)
    strict = lam.publish_version(FunctionName=fn)["Version"]

    lam.update_function_code(FunctionName=fn, ZipFile=_zip(_LENIENT))
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn, WaiterConfig=waiter_cfg)
    lenient = lam.publish_version(FunctionName=fn)["Version"]
    assert strict != lenient, f"both builds published as version {strict!r}"

    alias_arn = lam.create_alias(FunctionName=fn, Name="gate", FunctionVersion=strict)["AliasArn"]
    lam.add_permission(
        FunctionName=fn, Qualifier="gate", StatementId="appconfig-validator",
        Action="lambda:InvokeFunction", Principal="appconfig.amazonaws.com",
        SourceAccount=ctx.account,
    )

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-ala-"), Tags=tagmap)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="alias-profile", LocationUri="hosted",
        Validators=[{"Type": "LAMBDA", "Content": alias_arn}], Tags=tagmap,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    number = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, Content=b"limit=5",
        ContentType="text/plain",
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number),
        "ResourceNotFoundException"))

    def validate():
        return ac.validate_configuration(ApplicationId=app, ConfigurationProfileId=profile,
                                         ConfigurationVersion=str(number))

    got = None
    for attempt in range(8):
        got = _refusal(validate)
        # The alias's resource policy can take a moment to apply to AppConfig's invoke.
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
        "RuntimeError", f"strict build refuses {number}",
    ), f"validating through the alias on the strict version returned {got!r}"

    lam.update_alias(FunctionName=fn, Name="gate", FunctionVersion=lenient)
    pointed = lam.get_alias(FunctionName=fn, Name="gate")["FunctionVersion"]
    assert pointed == lenient, f"the alias reads back on version {pointed!r}, not {lenient!r}"
    status = None
    for attempt in range(8):
        try:
            status = validate()["ResponseMetadata"]["HTTPStatusCode"]
            break
        except ClientError as exc:
            # An alias move reaches the invoke path shortly after UpdateAlias returns.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert status == 204, f"validating through the alias on the lenient version answered {status}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
