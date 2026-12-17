"""jsonata-contains-number-pattern-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-contains-number-pattern-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATE = "Probe"
_EXPR = "$contains($states.input.text, $states.input.pattern)"

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "states.amazonaws.com"}}],
})


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so that only the resource's own absence codes are swallowed."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return call


def _seconds(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 20.0))


def _remove_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it no longer describes, or describes DELETING with no
    execution left running, so the role it was created with is never removed under it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    stop_at = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        live = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not live:
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"machine still {status!r} with {len(live)} running execution(s)")
        time.sleep(2)


def _jsonata_machine(ctx, output: dict) -> str:
    """A STANDARD JSONata machine whose first Pass state emits ``output``."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-jcont-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {
            _STATE: {"Type": "Pass", "Output": output, "Next": "Finish"},
            "Finish": {"Type": "Succeed"},
        },
    })
    machine = ctx.unique_name("sim2real-jcont-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=machine, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions refuses a role until IAM lets it be assumed; nothing reports that.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_gone_ok(lambda a=arn: _remove_machine(ctx, sfn, a),
                            "StateMachineDoesNotExist"))
    return arn


def _ended(ctx, sfn, machine_arn: str, payload) -> dict:
    """StartExecution with ``payload``; DescribeExecution once it is no longer RUNNING."""
    run_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(payload)
    )["executionArn"]
    stop_at = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        seen = sfn.describe_execution(executionArn=run_arn)
        if seen["status"] != "RUNNING":
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution still RUNNING at its deadline: {seen!r}")
        time.sleep(1)


def _event_kinds(sfn, execution_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
    return [event["type"] for page in pages for event in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$contains given a number as its pattern fails the execution with States.QueryEvaluationError
    and the argument 2 signature error, while the same digit as a string matches.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    arn = _jsonata_machine(ctx, {"found": "{% " + _EXPR + " %}"})

    hit = _ended(ctx, sfn, arn, {"text": "release v5.0", "pattern": "5"})
    assert hit["status"] == "SUCCEEDED", (
        f"a string pattern ended {hit['status']!r}: cause={hit.get('cause')!r}"
    )
    assert json.loads(hit["output"]) == {"found": True}, f"string pattern output {hit['output']!r}"
    miss = _ended(ctx, sfn, arn, {"text": "release v5.0", "pattern": "6"})
    assert json.loads(miss["output"]) == {"found": False}, (
        f"an absent string pattern output {miss.get('output')!r}"
    )

    bad = _ended(ctx, sfn, arn, {"text": "release v5.0", "pattern": 5})
    cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output/found' threw an error "
        'during evaluation. T0410: Argument 2 of function "contains" does not match function '
        "signature"
    )
    got = (bad["status"], bad.get("error"), bad.get("cause"))
    assert got == ("FAILED", "States.QueryEvaluationError", cause), f"number pattern gave {got!r}"
    assert bad.get("output") is None, f"the failed execution has output {bad.get('output')!r}"
    kinds = _event_kinds(sfn, bad["executionArn"])
    assert "PassStateExited" not in kinds and "SucceedStateEntered" not in kinds, (
        f"the failing Pass state still handed off: {kinds!r}"
    )
    assert kinds[-1] == "ExecutionFailed", f"history ends with {kinds[-1]!r}: {kinds!r}"

    again = _ended(ctx, sfn, arn, {"text": "release v5.0", "pattern": "v5"})
    assert json.loads(again["output"]) == {"found": True}, (
        f"after the refusal a string pattern output {again.get('output')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
