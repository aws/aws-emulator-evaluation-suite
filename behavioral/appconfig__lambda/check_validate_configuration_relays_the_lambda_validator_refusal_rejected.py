"""validate-configuration-relays-the-lambda-validator-refusal-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "validate-configuration-relays-the-lambda-validator-refusal-rejected"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_MARK = {"sim2real": CHECK}
_ALLOWED = json.dumps({"tier": "allowed"}).encode()
_BLOCKED = json.dumps({"tier": "blocked"}).encode()

# The validator decodes what it is handed and refuses any tier but "allowed", naming the version
# and the tier it saw, so the relayed refusal proves which version reached the function.
_SOURCE = """
import base64
import json


def handler(event, context):
    doc = json.loads(base64.b64decode(event["content"]))
    if doc.get("tier") != "allowed":
        raise ValueError(json.dumps({"saw": doc.get("tier"),
                                     "version": event["configurationVersion"]}))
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


def _validator(ctx, iam, lam) -> str:
    """The tier-checking validator, invocable by AppConfig in this account; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-vcrr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _SOURCE)
    name = ctx.unique_name("sim2real-xsvc-vcrf-")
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


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ValidateConfiguration runs the profile's LAMBDA validator on the named hosted version: content
    it accepts validates, and content it raises on is refused with the function's own error, which
    names that version.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    Reference: https://docs.aws.amazon.com/appconfig/latest/APIReference/API_ValidateConfiguration.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ac = ctx.client("appconfig")

    fn_arn = _validator(ctx, iam, lam)

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-vcra-"), Tags=_MARK)["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_application(ac, app_id), "ResourceNotFoundException"))
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-xsvc-vcrp-"), LocationUri="hosted",
        Type="AWS.Freeform", Validators=[{"Type": "LAMBDA", "Content": fn_arn}], Tags=_MARK,
    )["Id"]

    def put(content: bytes) -> int:
        return ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=content,
            ContentType="application/json",
        )["VersionNumber"]

    def validate(version: int):
        return ac.validate_configuration(ApplicationId=app_id, ConfigurationProfileId=profile_id,
                                         ConfigurationVersion=str(version))

    first = put(_ALLOWED)
    # Positive control: allowed content validates once the invoke grant is honoured.
    attempts = 0
    while True:
        try:
            validate(first)
            break
        except ClientError as exc:
            attempts += 1
            if exc.response["Error"]["Code"] != "BadRequestException" or attempts >= 8:
                raise
            time.sleep(min(2 ** attempts, 10))

    # The one break: the next version carries a tier the validator refuses.
    second = put(_BLOCKED)
    assert (first, second) == (1, 2), f"hosted versions were numbered {(first, second)!r}"
    code, message = _refused(lambda: validate(second))
    head, sep, body = message.partition("Payload: ")
    assert (code, head + sep) == (
        "BadRequestException", "Function Error: Unhandled, Log Result: null, Payload: "
    ), f"validating the blocked version gave {(code, message)!r}"
    relayed = json.loads(body)
    assert relayed["errorType"] == "ValueError", f"the relayed error was {relayed!r}"
    assert json.loads(relayed["errorMessage"]) == {"saw": "blocked", "version": str(second)}, (
        f"the validator must have seen version {second}'s content, relayed {relayed!r}"
    )

    # Restored: allowed content again validates, and the first version is still valid.
    third = put(_ALLOWED)
    validate(third)
    validate(first)
    kept = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=second,
    )
    assert kept["Content"].read() == _BLOCKED, "the refused version's content was not kept"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
