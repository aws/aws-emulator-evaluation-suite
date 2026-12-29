"""async-destination-naming-the-function-itself-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-destination-naming-the-function-itself-rejected"
GROUP = "async-destinations"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _undo_unless_gone(undo, *gone: str):
    """A teardown whose only tolerated refusals are the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _clear_log_group(logs, name: str, budget_s: float = 180.0) -> None:
    """Delete a function log group until it stays absent for three consecutive reads."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{name!r} still present after {budget_s}s of deletes")
            time.sleep(2)


def _refused_with(fn):
    """(code, message) of a refused call; raises when the call is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _role(ctx, iam, name: str, region: str) -> str:
    """Execution role allowed to invoke this check's own functions, so permission is not the cause."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_undo_unless_gone(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))
    invoke = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                       "Resource": f"arn:aws:lambda:{region}:{ctx.account}:function:{name}*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-own", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(_undo_unless_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-own"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, name: str, role_arn: str) -> str:
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                    "cannot be assumed" not in text) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_undo_unless_gone(lambda: lam.delete_function(FunctionName=name),
                                     "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _put_with_propagation(lam, name: str, destination: str):
    """PutFunctionEventInvokeConfig naming one function on both sides, retried only while the new
    invoke grant is not yet visible."""
    for attempt in range(10):
        try:
            return lam.put_function_event_invoke_config(
                FunctionName=name, MaximumRetryAttempts=0,
                DestinationConfig={"OnSuccess": {"Destination": destination},
                                   "OnFailure": {"Destination": destination}})
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                    "permission" not in text.lower()) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"PutFunctionEventInvokeConfig on {name} never returned")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """An asynchronous invoke configuration naming the function itself as its on-success or on-failure
    destination is refused and leaves the stored configuration as it was, while another function is
    accepted there.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-selfdest-")
    role_arn = _role(ctx, iam, base, ctx.region)

    source_arn = _function(ctx, lam, logs, f"{base}-src", role_arn)
    other_arn = _function(ctx, lam, logs, f"{base}-dst", role_arn)
    for fn_name, fn_arn in ((f"{base}-src", source_arn), (f"{base}-dst", other_arn)):
        assert re.fullmatch(
            rf"arn:aws:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn_name)}",
            fn_arn), f"CreateFunction returned a FunctionArn not of the function form: {fn_arn!r}"
    assert source_arn != other_arn, "two functions answered the same FunctionArn"

    stored = _put_with_propagation(lam, f"{base}-src", other_arn)
    ctx.on_cleanup(_undo_unless_gone(
        lambda: lam.delete_function_event_invoke_config(FunctionName=f"{base}-src"),
        "ResourceNotFoundException"))
    held = stored["DestinationConfig"]
    assert held == {"OnSuccess": {"Destination": other_arn},
                    "OnFailure": {"Destination": other_arn}}, (
        f"accepted configuration holds {held!r}")
    read = lam.get_function_event_invoke_config(FunctionName=f"{base}-src")
    assert read["DestinationConfig"] == held, (
        f"the accepted configuration reads back as {read['DestinationConfig']!r}")

    for side in ("OnSuccess", "OnFailure"):
        got = _refused_with(lambda s=side: lam.put_function_event_invoke_config(
            FunctionName=f"{base}-src", MaximumRetryAttempts=0,
            DestinationConfig={s: {"Destination": source_arn}}))
        assert got == ("InvalidParameterValueException",
                       "You can't specify the function as a destination for itself."), (
            f"naming the function as its own {side} destination answered {got!r}")
        kept = lam.get_function_event_invoke_config(FunctionName=f"{base}-src")
        assert (kept["DestinationConfig"], kept["MaximumRetryAttempts"]) == (held, 0), (
            f"after the refused {side} put the configuration reads "
            f"{kept['DestinationConfig']!r} retrying {kept.get('MaximumRetryAttempts')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
