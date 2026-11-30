"""function-role-trusted-only-by-states-rejected-by-lambda."""
from __future__ import annotations

import io
import json
import random
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-role-trusted-only-by-states-rejected-by-lambda"
GROUP = "permissions"
SERVICES = ["iam", "lambda", "stepfunctions"]

_HANDLER = """
def handler(event, context):
    return {"reversed": event["text"][::-1], "length": len(event["text"])}
"""
_TAG_VALUE = "shared-role-trust-per-service"
_NOT_ASSUMABLE = "The role defined for the function cannot be assumed by Lambda."
_ATTEMPTS = 10


def _swallow_missing(undo, *missing: str):
    """Cleanup that returns only on the resource's own not-found codes and re-raises the rest."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _sweep_log_group(logs, group: str, *, clear_reads: int = 3, every_s: float = 2.0,
                     budget_s: float = 40.0) -> None:
    """Delete ``group`` until ``clear_reads`` straight reads miss it; raise if it keeps returning."""
    cutoff = time.monotonic() + budget_s
    clear = 0
    while clear < clear_reads:
        present = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in present):
            clear = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clear += 1
        if clear < clear_reads:
            if time.monotonic() > cutoff:
                raise AssertionError(f"log group {group!r} reappeared throughout {budget_s}s")
            time.sleep(every_s)


def _trust(*services: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": list(services)}, "Action": "sts:AssumeRole"}]})


def _archive() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("reverse.py", _HANDLER)
    return raw.getvalue()


def _create_function(lam, name: str, role_arn: str) -> dict:
    return lam.create_function(
        FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="reverse.handler",
        Code={"ZipFile": _archive()}, Timeout=10, MemorySize=128, Tags={"sim2real": _TAG_VALUE})


def _execute(sfn, machine_arn: str, text: str) -> dict:
    """One execution, polled until it is no longer RUNNING."""
    arn = sfn.start_execution(stateMachineArn=machine_arn,
                              input=json.dumps({"text": text}))["executionArn"]
    give_up = time.monotonic() + 120
    while True:
        view = sfn.describe_execution(executionArn=arn)
        if view["status"] != "RUNNING":
            return view
        if time.monotonic() > give_up:
            raise AssertionError(f"execution did not leave RUNNING in 120s: {view['status']!r}")
        time.sleep(3)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Lambda refuses an execution role whose trust names only states.amazonaws.com; once the trust
    also names lambda.amazonaws.com the same create succeeds and a state machine on that role runs it.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    fn_name = ctx.unique_name("sim2real-xsvc-fn-")
    fn_arn_form = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    role = ctx.unique_name("sim2real-xsvc-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"),
                               Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn_form}]}
    iam.put_role_policy(RoleName=role, PolicyName="invoke", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_swallow_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="invoke"), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _sweep_log_group(ctx.client("logs"), f"/aws/lambda/{fn_name}"))
    # Registered before the create so an unexpected acceptance is still torn down.
    ctx.on_cleanup(_swallow_missing(lambda: lam.delete_function(FunctionName=fn_name),
                                    "ResourceNotFoundException"))
    try:
        accepted = _create_function(lam, fn_name, role_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a role Lambda may not assume was accepted: {accepted!r}")
    assert got == ("InvalidParameterValueException", _NOT_ASSUMABLE), (
        f"expected InvalidParameterValueException {_NOT_ASSUMABLE!r}; got {got!r}")
    try:
        lam.get_function(FunctionName=fn_name)
    except ClientError as exc:
        missing = exc.response["Error"]["Code"]
    else:
        raise AssertionError("the refused create left a function behind")
    assert missing == "ResourceNotFoundException", f"reading the refused function gave {missing!r}"

    iam.update_assume_role_policy(
        RoleName=role, PolicyDocument=_trust("lambda.amazonaws.com", "states.amazonaws.com"))
    pause = 2.0
    for attempt in range(_ATTEMPTS):
        try:
            fn_arn = _create_function(lam, fn_name, role_arn)["FunctionArn"]
            break
        except ClientError as exc:
            # The widened trust takes effect only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == _ATTEMPTS - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    assert fn_arn == fn_arn_form, f"function ARN {fn_arn!r} is not the granted resource form"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert lam.get_function_configuration(FunctionName=fn_name)["Role"] == role_arn, (
        "the created function does not run under the shared role")

    machine_arn = sfn.create_state_machine(
        name=ctx.unique_name("sim2real-xsvc-sm-"), roleArn=role_arn,
        definition=json.dumps({"StartAt": "Reverse", "States": {
            "Reverse": {"Type": "Task", "Resource": fn_arn, "End": True}}}),
        tags=[{"key": "sim2real", "value": _TAG_VALUE}])["stateMachineArn"]
    ctx.on_cleanup(_swallow_missing(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
                                    "StateMachineDoesNotExist"))
    rng = random.Random(machine_arn)
    text = "".join(rng.choice("abcdefghij") for _ in range(rng.randint(4, 12)))
    done = _execute(sfn, machine_arn, text)
    assert done["status"] == "SUCCEEDED", f"the Lambda Task on the shared role ended {done['status']!r}"
    assert json.loads(done["output"]) == {"reversed": text[::-1], "length": len(text)}, (
        f"execution output is not the function's reversal of {text!r}: {done['output']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
