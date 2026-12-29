"""start-execution-empty-string-input-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-empty-string-input-rejected"
GROUP = "execution-input"
SERVICES = ["stepfunctions"]

_REFUSED_INPUT = "Invalid State Machine Execution Input: 'Invalid execution input.'"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _machine_role(ctx) -> str:
    """A role only Step Functions may assume, with no permissions: the machine calls nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-noinput-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole should answer the role's own ARN, got {arn!r}"
    )
    return arn


def _delete_machine(sfn, arn: str) -> None:
    """Delete the machine, then poll until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 300
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the state machine still describes 300 s after its delete")
        time.sleep(2)


def _echo_machine(ctx, sfn, role_arn: str) -> str:
    """A Standard machine whose one Pass state returns its input; retried while the role propagates."""
    name = ctx.unique_name("sim2real-sfn-noinput-")
    asl = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(asl), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # a new role is refused until Step Functions can assume it; IAM exposes no condition
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
        expected = rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}"
        assert re.fullmatch(expected, arn), (
            f"CreateStateMachine should answer the machine's own ARN, got {arn!r}"
        )
        return arn
    raise AssertionError("unreachable")


def _finished(sfn, execution_arn: str) -> dict:
    """DescribeExecution once the run has left RUNNING."""
    deadline = time.monotonic() + 60
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("a Pass-only execution was still RUNNING after 60 s")
        time.sleep(1)


def _listed_names(sfn, machine_arn: str, want: set[str]) -> set[str]:
    """Execution names the machine lists, polled until they equal ``want`` or 60 s pass."""
    deadline = time.monotonic() + 60
    while True:
        pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
        names = {e["name"] for page in pages for e in page["executions"]}
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An empty input string is not JSON: StartExecution refuses it with InvalidExecutionInput and
    starts nothing, while "{}" and an omitted input both start a run that receives {}.
    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _echo_machine(ctx, sfn, _machine_role(ctx))
    execution_prefix = machine.replace(":stateMachine:", ":execution:", 1)

    omitted_name = ctx.unique_name("no-input-")
    omitted = sfn.start_execution(stateMachineArn=machine, name=omitted_name)
    assert omitted["executionArn"] == f"{execution_prefix}:{omitted_name}", (
        f"a named run should answer {execution_prefix}:{omitted_name}, got {omitted['executionArn']!r}"
    )
    omitted_run = _finished(sfn, omitted["executionArn"])
    assert (omitted_run["status"], omitted_run["input"]) == ("SUCCEEDED", "{}"), (
        f"a run started with no input should succeed holding '{{}}', got "
        f"{(omitted_run['status'], omitted_run['input'])!r}"
    )
    assert json.loads(omitted_run["output"]) == {}, (
        f"the Pass state should echo an empty object, got {omitted_run['output']!r}"
    )

    refused_name = ctx.unique_name("blank-input-")
    got = _refusal(lambda: sfn.start_execution(stateMachineArn=machine, name=refused_name, input=""))
    assert got == ("InvalidExecutionInput", _REFUSED_INPUT), (
        f"an empty input string should be refused as invalid JSON, got {got!r}"
    )

    refused_arn = f"{execution_prefix}:{refused_name}"
    missing = _refusal(lambda: sfn.describe_execution(executionArn=refused_arn))
    assert missing == ("ExecutionDoesNotExist", f"Execution Does Not Exist: '{refused_arn}'"), (
        f"the refused start must leave no execution behind, DescribeExecution gave {missing!r}"
    )

    # the refused call reserved nothing: the same name now starts with the documented "{}"
    braces = sfn.start_execution(stateMachineArn=machine, name=refused_name, input="{}")
    assert braces["executionArn"] == refused_arn, (
        f"the name the refused call carried should start a run at {refused_arn!r}, "
        f"got {braces['executionArn']!r}"
    )
    braces_run = _finished(sfn, refused_arn)
    assert (braces_run["status"], braces_run["input"]) == ("SUCCEEDED", "{}"), (
        f"a run started with '{{}}' should succeed holding it, got "
        f"{(braces_run['status'], braces_run['input'])!r}"
    )

    names = _listed_names(sfn, machine, {omitted_name, refused_name})
    assert names == {omitted_name, refused_name}, (
        f"the machine should list exactly the two accepted runs, listed {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
