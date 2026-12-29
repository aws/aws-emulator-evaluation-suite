"""legacy-lambda-arn-task-credentials-non-role-arn-fails-before-function-scheduled-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-lambda-arn-task-credentials-non-role-arn-fails-before-function-scheduled-rejected"
GROUP = "task-credentials"
SERVICES = ["stepfunctions"]

_STATE = "Reverse"
_HANDLER = (
    "def handler(event, context):\n"
    "    return {'reversed': event['text'][::-1]}\n"
)
_FUNCTION_EVENTS = {"LambdaFunctionScheduled", "LambdaFunctionScheduleFailed",
                    "LambdaFunctionStarted", "LambdaFunctionStartFailed", "LambdaFunctionFailed"}


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return call


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete ``name`` until several consecutive reads find it absent."""
    until = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > until:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _with_retry(call, code: str):
    """Retry ``call`` while IAM has not yet propagated a new role, answered as ``code``."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _finish(ctx, sfn, arn: str) -> dict:
    """DescribeExecution once the execution has left RUNNING."""
    left = ctx.time_left()
    until = time.monotonic() + (90 if left is None else max(5.0, min(90, left - 30)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > until:
            raise AssertionError(f"execution still RUNNING at the deadline: {desc['status']!r}")
        time.sleep(1)


def _events(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task naming a function by its Lambda ARN whose Credentials RoleArn is not an IAM role ARN
    fails States.Runtime before any LambdaFunction event (no LambdaFunctionStartFailed), while
    the task role ARN on the same machine invokes the function and returns its result.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/tutorial-access-cross-acct-resources.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    fn_role_name = ctx.unique_name("sim2real-behav-legcred-fn-")[:64]
    trust_lambda = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    fn_role = iam.create_role(RoleName=fn_role_name, Tags=marker,
                              AssumeRolePolicyDocument=json.dumps(trust_lambda))["Role"]
    ctx.on_cleanup(_teardown(lambda n=fn_role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-behav-legcred-")[:64]
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    fn_arn = _with_retry(lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.12", Handler="app.handler",
        Role=fn_role["Arn"], Code={"ZipFile": _zip()}, Timeout=10,
        Tags={"sim2real": CHECK})["FunctionArn"], "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    exec_name = ctx.unique_name("sim2real-behav-legcred-exec-")[:64]
    trust_states = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    exec_role = iam.create_role(RoleName=exec_name, Tags=marker,
                                AssumeRolePolicyDocument=json.dumps(trust_states))["Role"]
    ctx.on_cleanup(_teardown(lambda n=exec_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    task_name = ctx.unique_name("sim2real-behav-legcred-task-")[:64]
    trust_exec = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": exec_role["Arn"]}, "Action": "sts:AssumeRole"}]}
    # A trust policy naming a role IAM has just created is refused until that role propagates.
    task_role = _with_retry(lambda: iam.create_role(
        RoleName=task_name, Tags=marker,
        AssumeRolePolicyDocument=json.dumps(trust_exec))["Role"], "MalformedPolicyDocument")
    ctx.on_cleanup(_teardown(lambda n=task_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    invoke = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction",
        "Resource": [fn_arn, f"{fn_arn}:*"]}]}
    iam.put_role_policy(RoleName=task_name, PolicyName="invoke-function",
                        PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(_teardown(lambda n=task_name: iam.delete_role_policy(
        RoleName=n, PolicyName="invoke-function"), "NoSuchEntity"))

    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": task_role["Arn"]}]}
    iam.put_role_policy(RoleName=exec_name, PolicyName="assume-task-role",
                        PolicyDocument=json.dumps(assume))
    ctx.on_cleanup(_teardown(lambda n=exec_name: iam.delete_role_policy(
        RoleName=n, PolicyName="assume-task-role"), "NoSuchEntity"))

    definition = {"StartAt": _STATE, "States": {_STATE: {
        "Type": "Task", "Resource": fn_arn, "Credentials": {"RoleArn.$": "$.role"},
        "Parameters": {"text.$": "$.text"}, "End": True}}}
    machine_name = ctx.unique_name("sim2real-behav-legcred-sm-")[:80]
    machine = _with_retry(lambda: sfn.create_state_machine(
        name=machine_name, definition=json.dumps(definition), roleArn=exec_role["Arn"],
        tags=[{"key": "sim2real", "value": CHECK}]), "AccessDeniedException")["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=machine: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))

    text = f"step-{fn_name[-6:]}"
    good = None
    pause = 2.0
    for attempt in range(8):  # the task role and its grant reach STS and Lambda after a delay
        arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(
            {"role": task_role["Arn"], "text": text}))["executionArn"]
        good = _finish(ctx, sfn, arn)
        if good["status"] == "SUCCEEDED" or attempt == 7:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    assert good["status"] == "SUCCEEDED", (
        f"the task role ARN must let the function run; execution ended {good['status']!r} "
        f"with {good.get('error')!r}: {good.get('cause')!r}")
    assert json.loads(good["output"]) == {"reversed": text[::-1]}, (
        f"the function's result must be the execution output; got {good['output']!r}")
    good_types = [e["type"] for e in _events(sfn, good["executionArn"])]
    assert "LambdaFunctionSucceeded" in good_types, (
        f"the control's history lacks LambdaFunctionSucceeded: {good_types!r}")

    value = "not-a-role"
    arn = sfn.start_execution(stateMachineArn=machine, input=json.dumps(
        {"role": value, "text": text}))["executionArn"]
    desc = _finish(ctx, sfn, arn)
    assert desc["status"] == "FAILED", (
        f"a RoleArn of {value!r} must fail the execution; it ended {desc['status']!r}")
    events = _events(sfn, arn)
    types = [e["type"] for e in events]
    assert types == ["ExecutionStarted", "TaskStateEntered", "ExecutionFailed"], (
        f"a RoleArn of {value!r} must fail before any function event; history was {types!r}")
    assert not _FUNCTION_EVENTS & set(types), f"function events were recorded: {types!r}"
    entered = next(e for e in events if e["type"] == "TaskStateEntered")
    failure = events[-1]["executionFailedEventDetails"]
    credentials = json.dumps({"RoleArn": value}, separators=(",", ":"))
    expected = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id "
        f"#{entered['id']}). The Credentials '{credentials}' could not be used to start the "
        f"Task: [The value for the 'RoleArn' field is not a valid IAM role ARN]")
    got = (failure.get("error"), failure.get("cause"))
    assert got == ("States.Runtime", expected), (
        f"a RoleArn of {value!r} must fail as States.Runtime with {expected!r}; got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
