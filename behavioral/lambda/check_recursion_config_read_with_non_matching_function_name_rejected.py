"""recursion-config-read-with-non-matching-function-name-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recursion-config-read-with-non-matching-function-name-rejected"
GROUP = "recursion-config"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"
# The pattern as AWS prints it in the validation message, without anchors.
_PATTERN = (
    "(arn:(aws[a-zA-Z-]*)?:lambda:)?((eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\\d{1}:)?"
    "(\\d{12}:)?(function:)?([a-zA-Z0-9-_]+)"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _own_role(ctx, iam) -> str:
    """An execution role trusted by Lambda; its teardown is registered before it is returned."""
    name = ctx.unique_name("sim2real-recur-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, waiting out the window in which a new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _archive()}, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            assumable = "cannot be assumed" not in exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or assumable:
                raise
            if attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; back off and retry the create.
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetFunctionRecursionConfig takes an unqualified name, ARN or partial ARN; a qualified name
    or one with a character outside the name alphabet is refused by validation, not looked up.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role_arn = _own_role(ctx, iam)
    fn = ctx.unique_name("sim2real-recur-fn-")
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]

    arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    partial = f"{ctx.account}:function:{fn}"
    for form in (fn, arn, partial):
        loop = lam.get_function_recursion_config(FunctionName=form).get("RecursiveLoop")
        assert loop == "Terminate", (
            f"an unqualified reference of form {form.count(':')} colons read RecursiveLoop "
            f"{loop!r}, expected the default 'Terminate'"
        )

    qualified = f"{fn}:{version}"
    got = _refusal(lambda: lam.get_function_recursion_config(FunctionName=qualified))
    assert got == ("ValidationException",
                   f"1 validation error detected: Value '{qualified}' at 'functionName' failed to "
                   f"satisfy constraint: Member must satisfy regular expression pattern: {_PATTERN}"), (
        f"a version-qualified name was answered {got!r}"
    )

    dotted = f"{fn}.v"
    got = _refusal(lambda: lam.get_function_recursion_config(FunctionName=dotted))
    assert got == ("ValidationException",
                   f"1 validation error detected: Value '{dotted}' at 'functionName' failed to "
                   f"satisfy constraint: Member must satisfy regular expression pattern: {_PATTERN}"), (
        f"a name holding '.' was answered {got!r}"
    )

    absent = f"{fn}-absent"
    got = _refusal(lambda: lam.get_function_recursion_config(FunctionName=absent))
    assert got == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"a well-formed name of no function was answered {got!r}"
    )

    lam.put_function_recursion_config(FunctionName=fn, RecursiveLoop="Allow")
    loop = lam.get_function_recursion_config(FunctionName=partial).get("RecursiveLoop")
    assert loop == "Allow", f"after PutFunctionRecursionConfig Allow the partial ARN read {loop!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
