"""jsonata-uuid-given-an-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-uuid-given-an-argument-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_V4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

# The argument comes from the execution input, so the definition itself is valid and only the
# evaluation of the call can refuse it.
_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Route",
    "States": {
        "Route": {
            "Type": "Choice",
            "Choices": [{"Condition": "{% $exists($states.input.arg) %}", "Next": "WithArgument"}],
            "Default": "Bare",
        },
        "WithArgument": {
            "Type": "Pass",
            "Output": {"id": "{% $uuid($states.input.arg) %}"},
            "End": True,
        },
        "Bare": {
            "Type": "Pass",
            "Output": {"id": "{% $uuid() %}"},
            "End": True,
        },
    },
}


def _drop(undo, gone_code):
    """Cleanup that runs ``undo()``; only ``gone_code`` counts as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return run_it


def _new_machine(ctx, sfn, iam):
    """A STANDARD machine on a fresh role, retrying while the role is not yet assumable."""
    role = ctx.unique_name("sim2real-sfn-uuidarg-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfn-uuidarg-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_drop(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                         "StateMachineDoesNotExist"))
    return arn


def _delete_until_gone(ctx, sfn, arn):
    """Delete the machine and poll DescribeStateMachine until it refuses; return that refusal."""
    sfn.delete_state_machine(stateMachineArn=arn)
    budget_s = max(30.0, min(300.0, (ctx.time_left() or 300.0) - 30.0))
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still describable {budget_s:.0f}s after delete")
        time.sleep(2)


def _finish(ctx, sfn, machine_arn, payload):
    """Start one execution and poll DescribeExecution until it leaves RUNNING."""
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                   input=json.dumps(payload))["executionArn"]
    budget_s = max(20.0, min(120.0, (ctx.time_left() or 180.0) - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return exec_arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s:.0f}s")
        time.sleep(1)


def _history(sfn, exec_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [event for page in pages for event in page["events"]]


def _expect_refused(ctx, sfn, machine_arn, arg):
    """Run with ``arg`` passed to $uuid and grade the execution's failure and its history."""
    exec_arn, desc = _finish(ctx, sfn, machine_arn, {"arg": arg})
    assert desc["status"] == "FAILED", (
        f"$uuid({arg!r}) should fail the execution, it ended {desc['status']!r} with "
        f"output {desc.get('output')!r}"
    )
    assert desc.get("output") is None, f"a failed execution carried output {desc['output']!r}"

    events = _history(sfn, exec_arn)
    entered = [e["id"] for e in events if e["type"] == "PassStateEntered"
               and e["stateEnteredEventDetails"]["name"] == "WithArgument"]
    assert len(entered) == 1, f"WithArgument was entered {len(entered)} times"
    exited = [e["stateExitedEventDetails"]["name"] for e in events
              if e["type"] == "PassStateExited"]
    assert exited == [], f"the failing Pass state still exited: {exited!r}"
    failed = [e["executionFailedEventDetails"] for e in events if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1 and failed[0].get("error") == "States.QueryEvaluationError", (
        f"ExecutionFailed events in history: {failed!r}"
    )

    assert desc.get("error") == "States.QueryEvaluationError", (
        f"$uuid({arg!r}) failed with error {desc.get('error')!r}"
    )
    cause = desc.get("cause") or ""
    missing = [part for part in ("'WithArgument'", "'$uuid($states.input.arg)'", '"uuid"')
               if part not in cause]
    assert not missing, f"$uuid({arg!r}) failure cause lacks {missing!r}: {cause!r}"


def _expect_uuid(ctx, sfn, machine_arn):
    """Run with no argument and return the v4 UUID $uuid() produced."""
    _, desc = _finish(ctx, sfn, machine_arn, {})
    assert desc["status"] == "SUCCEEDED", (
        f"$uuid() with no argument ended {desc['status']!r}: "
        f"{desc.get('error')!r} {desc.get('cause')!r}"
    )
    produced = json.loads(desc["output"])["id"]
    assert _V4.match(produced), f"$uuid() produced {produced!r}, not a lowercase v4 UUID"
    return produced


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$uuid takes no arguments: called with a number or a string it fails the execution with
    States.QueryEvaluationError and no output, while $uuid() yields a v4 UUID before and after.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _new_machine(ctx, sfn, ctx.client("iam"))

    before = _expect_uuid(ctx, sfn, machine)
    _expect_refused(ctx, sfn, machine, 42)
    _expect_refused(ctx, sfn, machine, "seed")
    after = _expect_uuid(ctx, sfn, machine)
    assert after != before, f"two $uuid() executions produced the same value {after!r}"

    gone = _delete_until_gone(ctx, sfn, machine)
    code, message = gone
    assert (
        code == "StateMachineDoesNotExist"
        and message.startswith("State Machine Does Not Exist: '")
        and message.endswith(f":{machine.rsplit(':', 1)[-1]}'")
    ), (
        f"after delete, DescribeStateMachine answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
