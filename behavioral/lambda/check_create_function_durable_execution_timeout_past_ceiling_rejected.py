"""create-function-durable-execution-timeout-past-ceiling-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-durable-execution-timeout-past-ceiling-rejected"
GROUP = "durable-config"
SERVICES = ["lambda"]

# DurableConfig.ExecutionTimeout is 1..31622400 seconds (366 days).
_CEILING = 31622400

_HANDLER_SRC = "def handle(event, context):\n    return event\n"


def _code_of(call):
    try:
        value = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded but a refusal was expected: {value!r}")


def _safe(delete, *already_gone):
    def run_delete():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in already_gone:
                raise

    return run_delete


def _zipped() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("durable_app.py", _HANDLER_SRC)
    return raw.getvalue()


def _create(lam, name: str, role_arn: str, timeout: int):
    return lam.create_function(
        FunctionName=name,
        Runtime="python3.13",
        Role=role_arn,
        Handler="durable_app.handle",
        Code={"ZipFile": _zipped()},
        DurableConfig={"ExecutionTimeout": timeout},
        Tags={"sim2real": CHECK},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses DurableConfig.ExecutionTimeout one second past 366 days and no
    function exists afterwards, while the ceiling itself creates a function that reports it."""
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-durto-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "lambda.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_safe(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    accepted = ctx.unique_name("sim2real-durto-ok-")
    for attempt in range(10):
        try:
            _create(lam, accepted, role_arn, _CEILING)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # Only the new role not yet being assumable is waited out.
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(_safe(lambda: lam.delete_function(FunctionName=accepted),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=accepted, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    conf = lam.get_function_configuration(FunctionName=accepted)
    assert conf["DurableConfig"]["ExecutionTimeout"] == _CEILING, (
        f"a function created at the ceiling reports DurableConfig {conf['DurableConfig']!r}"
    )

    refused = ctx.unique_name("sim2real-durto-over-")
    # Registered first: a target that wrongly accepts the create must not leave a function.
    ctx.on_cleanup(_safe(lambda: lam.delete_function(FunctionName=refused),
                         "ResourceNotFoundException"))
    code, message = _code_of(lambda: _create(lam, refused, role_arn, _CEILING + 1))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{_CEILING + 1}' at "
        "'durableConfig.executionTimeout' failed to satisfy constraint: Member must have value "
        f"less than or equal to {_CEILING}",
    ), f"ExecutionTimeout {_CEILING + 1} was answered with {code!r}: {message!r}"

    refused_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{refused}"
    code, message = _code_of(lambda: lam.get_function(FunctionName=refused))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Function not found: {refused_arn}",
    ), f"after the refusal, reading the refused function gave {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
