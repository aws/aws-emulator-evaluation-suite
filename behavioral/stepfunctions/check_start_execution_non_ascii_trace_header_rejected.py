"""start-execution-non-ascii-trace-header-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-non-ascii-trace-header-rejected"
GROUP = "trace-header-validation"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_DEFINITION = {
    "Comment": "Echoes its input through a single Pass state.",
    "StartAt": "Relay",
    "States": {"Relay": {"Type": "Pass", "End": True}},
}

_ASCII_HEADER = "Sampled=0;Note=plain-ascii"
_NON_ASCII_HEADER = "Sampled=0;Note=café"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` that ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until the delete is recorded; no run of it is active."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for attempt in range(10):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(min(2 ** attempt, 5))
    raise AssertionError(f"state machine status still {status!r} after the delete")


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """Create the machine, retrying while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _terminal(sfn, execution_arn: str) -> dict:
    """Poll DescribeExecution until the run leaves RUNNING."""
    for attempt in range(30):
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        time.sleep(min(1 + attempt, 5))
    raise AssertionError("execution still RUNNING after the poll budget")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartExecution refuses a traceHeader holding a non-ASCII character and starts no run,
    while the same call with an all-ASCII header starts a run that succeeds with its input.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-thdr-")
    machine = ctx.unique_name("sim2real-sfn-thdr-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    sm_arn = _create_machine(sfn, machine, role_arn)
    ctx.on_cleanup(
        _teardown(lambda: _drop_machine(sfn, sm_arn), "StateMachineDoesNotExist")
    )

    payload = {"order": 7, "label": "ascii-control"}
    accepted = sfn.start_execution(
        stateMachineArn=sm_arn,
        name="ascii-header",
        input=json.dumps(payload),
        traceHeader=_ASCII_HEADER,
    )
    done = _terminal(sfn, accepted["executionArn"])
    assert done["status"] == "SUCCEEDED", (
        f"the ASCII-header run ended {done['status']!r}, expected 'SUCCEEDED'"
    )
    assert json.loads(done["output"]) == payload, (
        f"the Pass state returned {done['output']!r}, expected its input {payload!r}"
    )

    refused_name = "non-ascii-header"
    code, message = _refusal(
        lambda: sfn.start_execution(
            stateMachineArn=sm_arn,
            name=refused_name,
            input=json.dumps(payload),
            traceHeader=_NON_ASCII_HEADER,
        )
    )
    expected = (
        f"1 validation error detected: Value '{_NON_ASCII_HEADER}' at 'traceHeader' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: \\p{ASCII}*"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a non-ASCII traceHeader was refused with {(code, message)!r}, "
        f"expected {('ValidationException', expected)!r}"
    )

    refused_arn = sm_arn.replace(":stateMachine:", ":execution:", 1) + ":" + refused_name
    code, message = _refusal(lambda: sfn.describe_execution(executionArn=refused_arn))
    assert (code, message) == ("ExecutionDoesNotExist", f"Execution Does Not Exist: '{refused_arn}'"), (
        f"describing the refused run gave {(code, message)!r}, expected ExecutionDoesNotExist"
    )

    # The listing may trail the run it reports; poll until the accepted run appears.
    for attempt in range(10):
        names = {
            e["name"]
            for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn)
            for e in page["executions"]
        }
        if "ascii-header" in names:
            break
        time.sleep(min(2 ** attempt, 5))
    assert names == {"ascii-header"}, (
        f"the machine lists executions {sorted(names)!r}, expected only the ASCII-header run"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
