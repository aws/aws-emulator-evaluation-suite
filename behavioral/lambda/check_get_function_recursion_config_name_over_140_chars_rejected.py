"""get-function-recursion-config-name-over-140-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-function-recursion-config-name-over-140-chars-rejected"
GROUP = "validation"
SERVICES = ["lambda"]


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", "def handler(event, context):\n    return 'loop-probe'\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-recur-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(lam, **kwargs):
    """CreateFunction, retrying only the not-yet-assumable role refusal of a fresh role."""
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 16))  # IAM propagation exposes no condition to poll
    raise AssertionError("the new execution role never became assumable by Lambda")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetFunctionRecursionConfig resolves a function by name or ARN, answers a well-formed
    140-character unknown name with not-found, and refuses a 141-character name as invalid.
    """
    lam = ctx.client("lambda")
    role_arn = _execution_role(ctx)
    fn = ctx.unique_name("sim2real-behav-recur-")
    _create_when_role_assumable(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package()}, Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    default = lam.get_function_recursion_config(FunctionName=fn)
    assert default.get("RecursiveLoop") == "Terminate", (
        f"a new function's recursion setting read back as {default.get('RecursiveLoop')!r}"
    )
    lam.put_function_recursion_config(FunctionName=fn, RecursiveLoop="Allow")
    by_arn = lam.get_function_recursion_config(FunctionName=fn_arn)
    assert by_arn.get("RecursiveLoop") == "Allow", (
        f"after setting Allow by name, the read by ARN returned {by_arn.get('RecursiveLoop')!r}"
    )

    at_limit = (fn + "-" + "r" * 140)[:140]
    assert len(at_limit) == 140, f"built a name of {len(at_limit)} characters"
    missing = _refusal(lambda: lam.get_function_recursion_config(FunctionName=at_limit))
    assert missing == (
        "ResourceNotFoundException",
        "The resource you requested does not exist.",
    ), f"a 140-character unknown name was answered with {missing!r}"

    over = at_limit + "r"
    refused = _refusal(lambda: lam.get_function_recursion_config(FunctionName=over))
    assert refused == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'functionName' failed to satisfy "
        "constraint: Member must have length less than or equal to 140",
    ), f"a 141-character name was answered with {refused!r}"

    after = lam.get_function_recursion_config(FunctionName=fn)
    assert after.get("RecursiveLoop") == "Allow", (
        f"the existing function's setting changed to {after.get('RecursiveLoop')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
