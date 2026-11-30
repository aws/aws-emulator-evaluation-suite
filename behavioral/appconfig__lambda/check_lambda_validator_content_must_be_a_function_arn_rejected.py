"""lambda-validator-content-must-be-a-function-arn-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-validator-content-must-be-a-function-arn-rejected"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_MARK = {"sim2real": CHECK}
_HANDLER = "def handler(event, context):\n    return None\n"
_ID = re.compile(r"[a-z0-9]{4,7}")
_SCHEMA = json.dumps(
    {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": {"limit": {"type": "integer"}},
        "required": ["limit"],
    }
)


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone_ok(undo, *codes):
    """A teardown that treats only the named not-found codes as already deleted."""

    def inner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return inner


def _reap_log_group(logs, name, reads=3, pause=2.0, budget=120.0):
    """Delete a log group until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget}s")
            time.sleep(pause)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, iam, logs):
    """A no-op Python function under a fresh trust-only role; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-acv-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-acv-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip(_HANDLER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": code},
                Timeout=10,
                Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _gone_ok(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    fn_shape = rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}"
    assert re.fullmatch(fn_shape, arn), (
        f"CreateFunction FunctionArn should be the unqualified ARN of function {name} "
        f"in this account and Region; got {len(arn)} chars"
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _drop_application(ac, app_id):
    """Delete every profile of the application, then the application."""
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    for page in pages:
        for item in page["Items"]:
            ac.delete_configuration_profile(
                ApplicationId=app_id,
                ConfigurationProfileId=item["Id"],
                DeletionProtectionCheck="BYPASS",
            )
    _gone_ok(lambda: ac.delete_application(ApplicationId=app_id), "ResourceNotFoundException")()


def _profile_names(ac, app_id):
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    return sorted(item["Name"] for page in pages for item in page["Items"])


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A LAMBDA validator's content is read as an ARN: JSON schema text there, which holds no
    twelve-digit account ID, is refused and creates no profile, while a profile whose LAMBDA
    validator holds the function's ARN is stored as sent.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    ac = ctx.client("appconfig")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_arn = _make_function(ctx, lam, iam, logs)

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acv-app-"), Tags=_MARK)[
        "Id"
    ]
    ctx.on_cleanup(lambda: _drop_application(ac, app_id))
    assert _ID.fullmatch(app_id), f"CreateApplication returned an Id of shape {app_id!r}"

    good_name = ctx.unique_name("sim2real-xsvc-acv-ok-")
    matched = [{"Type": "LAMBDA", "Content": fn_arn}, {"Type": "JSON_SCHEMA", "Content": _SCHEMA}]
    good_id = ac.create_configuration_profile(
        ApplicationId=app_id,
        Name=good_name,
        LocationUri="hosted",
        Validators=matched,
        Tags=_MARK,
    )["Id"]
    assert _ID.fullmatch(good_id), f"CreateConfigurationProfile returned an Id of shape {good_id!r}"
    stored = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=good_id)
    assert stored["Validators"] == matched, (
        f"matching validators must be stored as sent, got {stored.get('Validators')!r}"
    )

    schema_as_lambda = ctx.unique_name("sim2real-xsvc-acv-l-")
    code, message = _refusal(
        lambda: ac.create_configuration_profile(
            ApplicationId=app_id,
            Name=schema_as_lambda,
            LocationUri="hosted",
            Validators=[{"Type": "LAMBDA", "Content": _SCHEMA}],
            Tags=_MARK,
        )
    )
    assert (code, message) == (
        "BadRequestException",
        f"ARN {_SCHEMA} is invalid due to not containing a twelve digit account ID.",
    ), (
        f"a LAMBDA validator holding schema text gave {(code, message)!r}"
    )

    names = _profile_names(ac, app_id)
    assert names == [good_name], (
        f"only the profile whose LAMBDA validator names a function ARN may exist in the application, got {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
