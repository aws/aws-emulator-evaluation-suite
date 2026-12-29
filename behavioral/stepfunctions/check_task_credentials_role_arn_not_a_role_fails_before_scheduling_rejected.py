"""task-credentials-role-arn-not-a-role-fails-before-scheduling-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-credentials-role-arn-not-a-role-fails-before-scheduling-rejected"
GROUP = "task-credentials"
SERVICES = ["stepfunctions"]

_STATE = "WhoAmI"
_START_EVENTS = {"TaskStartFailed", "TaskScheduled", "TaskStarted", "TaskFailed"}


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


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 30)))


def _finish(ctx, sfn, arn: str) -> dict:
    """DescribeExecution once the execution has left RUNNING."""
    until = _deadline(ctx, 90)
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Task whose Credentials RoleArn resolves to a value that is not an IAM role ARN fails the
    execution with States.Runtime before any task event (no TaskStartFailed or TaskScheduled),
    while the same machine given the role ARN runs the call under that role.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/tutorial-access-cross-acct-resources.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    exec_name = ctx.unique_name("sim2real-behav-sfncred-exec-")[:64]
    trust_states = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    exec_role = iam.create_role(RoleName=exec_name, Tags=marker,
                                AssumeRolePolicyDocument=json.dumps(trust_states))["Role"]
    ctx.on_cleanup(_teardown(lambda n=exec_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    task_name = ctx.unique_name("sim2real-behav-sfncred-task-")[:64]
    trust_exec = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": exec_role["Arn"]}, "Action": "sts:AssumeRole"}]}
    # A trust policy naming a role IAM has just created is refused until that role propagates.
    task_role = _with_retry(lambda: iam.create_role(
        RoleName=task_name, Tags=marker,
        AssumeRolePolicyDocument=json.dumps(trust_exec))["Role"], "MalformedPolicyDocument")
    ctx.on_cleanup(_teardown(lambda n=task_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": task_role["Arn"]}]}
    iam.put_role_policy(RoleName=exec_name, PolicyName="assume-task-role",
                        PolicyDocument=json.dumps(assume))
    ctx.on_cleanup(_teardown(lambda n=exec_name: iam.delete_role_policy(
        RoleName=n, PolicyName="assume-task-role"), "NoSuchEntity"))

    definition = {"StartAt": _STATE, "States": {_STATE: {
        "Type": "Task", "Resource": "arn:aws:states:::aws-sdk:sts:getCallerIdentity",
        "Credentials": {"RoleArn.$": "$.role"}, "Parameters": {}, "End": True}}}
    machine_name = ctx.unique_name("sim2real-behav-sfncred-")[:80]
    machine = _with_retry(lambda: sfn.create_state_machine(
        name=machine_name, definition=json.dumps(definition), roleArn=exec_role["Arn"],
        tags=[{"key": "sim2real", "value": CHECK}]), "AccessDeniedException")["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=machine: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))

    # Positive control: the task role is assumed for the call once IAM has propagated it.
    good = None
    pause = 2.0
    for attempt in range(8):
        arn = sfn.start_execution(stateMachineArn=machine,
                                  input=json.dumps({"role": task_role["Arn"]}))["executionArn"]
        good = _finish(ctx, sfn, arn)
        if good["status"] == "SUCCEEDED" or attempt == 7:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    assert good["status"] == "SUCCEEDED", (
        f"the task role ARN must let the call run; execution ended {good['status']!r} "
        f"with {good.get('error')!r}: {good.get('cause')!r}")
    caller = json.loads(good["output"])
    expected_prefix = f"arn:aws:sts::{ctx.account}:assumed-role/{task_name}/"
    assert caller["Arn"].startswith(expected_prefix), (
        f"the call must run as the task role, an assumed-role ARN of {task_name!r}; "
        f"got an ARN of shape {caller['Arn'].split('/')[0]!r}")
    good_types = [e["type"] for e in _events(sfn, good["executionArn"])]
    assert "TaskSucceeded" in good_types, f"the control's history lacks TaskSucceeded: {good_types!r}"

    not_role_values = ["not-a-role", f"arn:aws:iam::{ctx.account}:user/{task_name}"]
    for value in not_role_values:
        arn = sfn.start_execution(stateMachineArn=machine,
                                  input=json.dumps({"role": value}))["executionArn"]
        desc = _finish(ctx, sfn, arn)
        assert desc["status"] == "FAILED", (
            f"a RoleArn of {value!r} must fail the execution; it ended {desc['status']!r}")
        events = _events(sfn, arn)
        types = [e["type"] for e in events]
        assert types == ["ExecutionStarted", "TaskStateEntered", "ExecutionFailed"], (
            f"a RoleArn of {value!r} must fail before any task event; history was {types!r}")
        assert not _START_EVENTS & set(types), f"task events were recorded: {types!r}"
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
