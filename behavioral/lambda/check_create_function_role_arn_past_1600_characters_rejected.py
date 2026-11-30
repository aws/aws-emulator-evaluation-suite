"""create-function-role-arn-past-1600-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-role-arn-past-1600-characters-rejected"
GROUP = "execution-role"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'echo': event}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop(undo, gone_code):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise
    return go


def _clear_log_group(logs, name):
    """Delete the function's log group until three reads in a row find none."""
    deadline = time.monotonic() + 40
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _drop(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing")
            time.sleep(2)


def _own_role(ctx, iam):
    name = ctx.unique_name("sim2real-rolelen-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _own_function(ctx, lam, logs, role_arn, tag_map=None):
    name = ctx.unique_name("sim2real-rolelen-fn-")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip_bytes()
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="main.handler", Code={"ZipFile": code},
                                Tags=tag_map or {"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role IAM has just created may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20)
    ctx.on_cleanup(_drop(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction checks a 1600-character Role ARN only for assumability, refuses a 1601-character
    one as an ARN too long to parse and a 10001-character one as too long, creating no function.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role = _own_role(ctx, iam)
    fn = _own_function(ctx, lam, logs, role)
    got = lam.get_function_configuration(FunctionName=fn)["Role"]
    assert got == role, "the created function does not carry the execution role it was given"

    code_zip = _zip_bytes()
    probe = ctx.unique_name("sim2real-rolelen-no-")

    def attempt(role_arn):
        return _refusal(lambda: lam.create_function(
            FunctionName=probe, Runtime="python3.13", Role=role_arn, Handler="main.handler",
            Code={"ZipFile": code_zip}, Tags={"sim2real": CHECK}))

    own_stem = f"arn:aws:iam::{ctx.account}:role/"
    widest = own_stem + "r" * (1600 - len(own_stem))
    code, msg = attempt(widest)
    assert (code, msg) == (
        "InvalidParameterValueException",
        "The role defined for the function cannot be assumed by Lambda.",
    ), f"a 1600-character role ARN drew {code!r}: {msg[:200]!r}"

    # The documentation account keeps the echoed ARN free of this account's id.
    doc_stem = "arn:aws:iam::111122223333:role/"
    one_over = doc_stem + "r" * (1601 - len(doc_stem))
    code, msg = attempt(one_over)
    assert (code, msg) == (
        "InvalidParameterValueException",
        f"Could not construct arn object from role arn. Error : ARNs must be at most 1600: {one_over}",
    ), f"a 1601-character role ARN drew {code!r}: {msg[:120]!r}...{msg[-60:]!r}"

    past_model = doc_stem + "r" * (10001 - len(doc_stem))
    code, msg = attempt(past_model)
    want = (f"1 validation error detected: Value '{past_model}' at 'role' failed to satisfy "
            "constraint: Member must have length less than or equal to 10000")
    assert (code, msg) == ("ValidationException", want), (
        f"a 10001-character role ARN drew {code!r}: {msg[:120]!r}...{msg[-60:]!r}"
    )

    gone, gone_msg = _refusal(lambda: lam.get_function(FunctionName=probe))
    assert gone == "ResourceNotFoundException", (
        f"a refused CreateFunction left something readable: {gone!r} {gone_msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
