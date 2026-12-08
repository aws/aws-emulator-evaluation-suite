"""json-schema-validator-holding-a-function-arn-refuses-validation-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "json-schema-validator-holding-a-function-arn-refuses-validation-rejected"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_MARK = {"sim2real": CHECK}
_CONTENT = json.dumps({"feature": "on"}).encode()
_SWITCHED_OFF = json.dumps({"feature": "off"}).encode()

# The validator accepts only feature "on" and otherwise raises with the value it decoded, so a
# relayed refusal shows the function itself ran on the version it was handed.
_SOURCE = """
import base64
import json


def handler(event, context):
    state = json.loads(base64.b64decode(event["content"])).get("feature")
    if state != "on":
        raise RuntimeError("feature is " + str(state))
    return None
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises, quoting the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _validator_function(ctx, iam, lam) -> str:
    """The feature-checking validator function, invocable by AppConfig; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-jsvr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _SOURCE)
    name = ctx.unique_name("sim2real-xsvc-jsvf-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=name, StatementId="appconfig-validate", Action="lambda:InvokeFunction",
        Principal="appconfig.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _drop_application(ac, app_id: str) -> None:
    """Delete the application's profiles with their hosted versions, then the application."""
    for page in ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id):
        for item in page["Items"]:
            versions = ac.get_paginator("list_hosted_configuration_versions").paginate(
                ApplicationId=app_id, ConfigurationProfileId=item["Id"]
            )
            for vpage in versions:
                for v in vpage["Items"]:
                    ac.delete_hosted_configuration_version(
                        ApplicationId=app_id, ConfigurationProfileId=item["Id"],
                        VersionNumber=v["VersionNumber"],
                    )
            ac.delete_configuration_profile(ApplicationId=app_id,
                                            ConfigurationProfileId=item["Id"])
    ac.delete_application(ApplicationId=app_id)


def _profile_with_version(ac, ctx, app_id: str, validators: list) -> tuple[str, int]:
    """A hosted profile with ``validators`` holding one version of the accepted content."""
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-xsvc-jsvp-"), LocationUri="hosted",
        Type="AWS.Freeform", Validators=validators, Tags=_MARK,
    )["Id"]
    stored = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
    assert stored["Validators"] == validators, (
        f"validators must be stored as sent, got {stored.get('Validators')!r} for {validators!r}"
    )
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=_CONTENT,
        ContentType="application/json",
    )["VersionNumber"]
    return profile_id, version


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ValidateConfiguration refuses a version under a stored JSON_SCHEMA validator holding a
    function ARN as an invalid schema naming it, while that ARN as a LAMBDA validator runs the
    function, passing the same content and relaying the function's refusal of other content.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ac = ctx.client("appconfig")

    fn_arn = _validator_function(ctx, iam, lam)

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-jsva-"), Tags=_MARK)["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_application(ac, app_id), "ResourceNotFoundException"))

    # Legal neighbour: the ARN under the LAMBDA type validates the content through the function.
    lambda_profile, lambda_version = _profile_with_version(
        ac, ctx, app_id, [{"Type": "LAMBDA", "Content": fn_arn}]
    )
    attempts = 0
    while True:
        try:
            ac.validate_configuration(ApplicationId=app_id, ConfigurationProfileId=lambda_profile,
                                      ConfigurationVersion=str(lambda_version))
            break
        except ClientError as exc:
            # The invoke grant just added may take a moment to be honoured.
            attempts += 1
            if exc.response["Error"]["Code"] != "BadRequestException" or attempts >= 8:
                raise
            time.sleep(min(2 ** attempts, 10))

    # The function really runs under the LAMBDA type: content it raises on is refused with its error.
    off_version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=lambda_profile, Content=_SWITCHED_OFF,
        ContentType="application/json",
    )["VersionNumber"]
    code, message = _refused(
        lambda: ac.validate_configuration(
            ApplicationId=app_id, ConfigurationProfileId=lambda_profile,
            ConfigurationVersion=str(off_version),
        )
    )
    head, sep, payload = message.partition("Payload: ")
    assert (code, head + sep) == (
        "BadRequestException", "Function Error: Unhandled, Log Result: null, Payload: "
    ), f"validating feature off under the LAMBDA validator gave {(code, message)!r}"
    raised = json.loads(payload)
    assert (raised["errorType"], raised["errorMessage"]) == ("RuntimeError", "feature is off"), (
        f"the LAMBDA validator must relay the function's own error, relayed {raised!r}"
    )

    # The one break: the same ARN as a JSON_SCHEMA validator over the accepted content.
    schema_profile, schema_version = _profile_with_version(
        ac, ctx, app_id, [{"Type": "JSON_SCHEMA", "Content": fn_arn}]
    )
    code, message = _refused(
        lambda: ac.validate_configuration(
            ApplicationId=app_id, ConfigurationProfileId=schema_profile,
            ConfigurationVersion=str(schema_version),
        )
    )
    # The schema parser's own report follows this marker; only the service's lead is graded.
    lead, marker, _ = message.partition("Original error message:")
    assert (code, lead + marker) == (
        "BadRequestException",
        f"Could not build JSON schema from invalid input:\n {fn_arn}.\n Original error message:",
    ), f"validating under a JSON_SCHEMA validator holding a function ARN gave {(code, message)!r}"

    # The refused version is still stored as written; only its validation failed.
    held = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=schema_profile,
        VersionNumber=schema_version,
    )
    assert held["Content"].read() == _CONTENT, "the refused version's content was not kept"

    # The neighbour still validates after the refusal.
    ac.validate_configuration(ApplicationId=app_id, ConfigurationProfileId=lambda_profile,
                              ConfigurationVersion=str(lambda_version))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
