"""validate-configuration-without-appconfig-invoke-grant-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "validate-configuration-without-appconfig-invoke-grant-rejected"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_MARK = {"sim2real": CHECK}
_ID = re.compile(r"[a-z0-9]{4,7}")  # the model's pattern for AppConfig ids

# The validator accepts every version and logs which one it was handed, so its log group is
# the record of which ValidateConfiguration calls reached it.
_SOURCE = """
import json


def handler(event, context):
    print(json.dumps({"checked": event["configurationVersion"]}))
    return None
"""

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _checked_versions(logs, group: str) -> set[str]:
    """Every configuration version the validator logged as handed to it."""
    seen: set[str] = set()
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern='"checked"')
        for page in pages:
            for event in page["events"]:
                seen.add(json.loads(event["message"])["checked"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return seen


def _validator(ctx, iam, lam, logs) -> str:
    """The logging validator, with no resource policy; returns its ARN."""
    fn = ctx.unique_name("sim2real-xsvc-vng-")
    group = f"/aws/lambda/{fn}"
    role = ctx.unique_name("sim2real-xsvc-vngr-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = iam.get_role(RoleName=role)["Role"]["Arn"].split(":")[1]
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    iam.put_role_policy(RoleName=role, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                  "logs:PutLogEvents"],
                       "Resource": [group_arn, f"{group_arn}:*"]}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="logs"),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("validator.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="validator.handler",
                Role=role_arn, Code={"ZipFile": blob.getvalue()}, Timeout=10, Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a role created moments ago until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:{partition}:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}",
        arn,
    ), f"CreateFunction returned an ARN of an unexpected form: {arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ValidateConfiguration is refused while the LAMBDA validator grants appconfig.amazonaws.com no
    invoke permission, and the function never runs; once the grant exists the same call validates
    and the function logs the version it was handed.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ac = ctx.client("appconfig")

    fn_arn = _validator(ctx, iam, lam, logs)
    group = f"/aws/lambda/{fn_arn.rsplit(':', 1)[1]}"

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-vnga-"), Tags=_MARK)["Id"]
    assert _ID.fullmatch(app), f"CreateApplication returned an id of an unexpected form: {app!r}"
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="validated-profile", LocationUri="hosted", Type="AWS.Freeform",
        Validators=[{"Type": "LAMBDA", "Content": fn_arn}], Tags=_MARK,
    )["Id"]
    assert _ID.fullmatch(profile), f"the profile was given an id of an unexpected form: {profile!r}"
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))

    def put(doc: dict) -> str:
        number = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile,
            Content=json.dumps(doc).encode(), ContentType="application/json",
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda n=number: ac.delete_hosted_configuration_version(
                ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=n),
            "ResourceNotFoundException"))
        return str(number)

    def validate(version: str):
        return ac.validate_configuration(ApplicationId=app, ConfigurationProfileId=profile,
                                         ConfigurationVersion=version)

    refused_version = put({"color": "blue"})
    got = _refusal(lambda: validate(refused_version))
    denied = (
        f"Error when calling lambda function {fn_arn}. Access denied. Please supply "
        "appconfig.amazonaws.com with resource permissions to lambda function"
    )
    assert got == ("BadRequestException", denied), (
        f"ValidateConfiguration with no invoke grant on the validator returned {got!r}"
    )
    policy = _refusal(lambda: lam.get_policy(FunctionName=fn_arn))[0]
    assert policy == "ResourceNotFoundException", (
        f"the validator was expected to carry no resource policy, GetPolicy gave {policy!r}"
    )

    lam.add_permission(
        FunctionName=fn_arn, StatementId="appconfig-validate", Action="lambda:InvokeFunction",
        Principal="appconfig.amazonaws.com", SourceAccount=ctx.account,
    )
    granted_version = put({"color": "green"})
    for attempt in range(10):
        try:
            validate(granted_version)
            break
        except ClientError as exc:
            # The new resource policy can take a moment to apply to AppConfig's invoke.
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != ("BadRequestException", denied) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))

    # Log ingestion is not ordered across invocations, so once the granted line lands the group
    # is read on through a quiet window before the refused version's absence counts.
    deadline = time.monotonic() + 120
    seen = _checked_versions(logs, group)
    while granted_version not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"the granted validation was never logged; saw {seen!r}")
        time.sleep(2)
        seen = _checked_versions(logs, group)
    quiet_until = time.monotonic() + 45
    while True:
        assert seen == {granted_version}, (
            f"the validator logged versions {sorted(seen)!r}; only {granted_version!r} was granted"
        )
        if time.monotonic() > quiet_until:
            break
        time.sleep(2)
        seen = _checked_versions(logs, group)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
