"""start-at-state-receives-the-execution-input-and-context-keeps-the-original."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-at-state-receives-the-execution-input-and-context-keeps-the-original"
GROUP = "input-output"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# StartAt names the state listed second, so the state listed first runs only after it.
_DEFINITION = json.dumps({
    "StartAt": "Entry",
    "States": {
        "Report": {
            "Type": "Pass",
            "Parameters": {"previous.$": "$", "original.$": "$$.Execution.Input"},
            "End": True,
        },
        "Entry": {"Type": "Pass", "Result": {"replaced": True}, "Next": "Report"},
    },
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_assumable(call):
    """Run ``call``; a role created moments ago is refused until states can assume it."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it reads DELETING or is gone."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 120 s after DeleteStateMachine")


def _execute(ctx, sfn, sm_arn: str, sm_name: str, **start) -> tuple[dict, list]:
    """Run one execution to its end; returns its description and its full history."""
    execution_arn = sfn.start_execution(stateMachineArn=sm_arn, **start)["executionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:execution:"
        rf"{re.escape(sm_name)}:[0-9A-Za-z_-]{{1,80}}",
        execution_arn,
    ), "StartExecution returned an execution ARN not of the form arn:...:execution:<machine>:<name>"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(90.0, left - 60))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING when its wait ran out")
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        events.extend(page["events"])
    return desc, events


def _entered(events: list) -> list[tuple[str, object]]:
    """(state name, parsed input) for each state entered, in event-id order."""
    out = []
    for e in sorted(events, key=lambda ev: ev["id"]):
        details = e.get("stateEnteredEventDetails")
        if details is not None:
            out.append((details["name"], json.loads(details["input"])))
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """The StartAt state, not the first state listed, receives the execution input unchanged
    ({} when none is given), and $$.Execution.Input still holds it after a state replaced it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-statemachines.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-sfn-startin-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Description="sim2real execution role with no permissions",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        "CreateRole returned a role ARN not of the form arn:...:iam::<account>:role/<name>"
    )

    sm_name = ctx.unique_name("sim2real-sfn-startin-")
    sm_arn = _until_assumable(lambda: sfn.create_state_machine(
        name=sm_name, definition=_DEFINITION,
        roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
    ))["stateMachineArn"]
    ctx.on_cleanup(lambda: _delete_machine(sfn, sm_arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(sm_name)}",
        sm_arn,
    ), "CreateStateMachine returned an ARN not of the form arn:...:stateMachine:<name>"

    payload = {
        "order": {"id": ctx.unique_name("o-"), "lines": [{"sku": "A-1", "qty": 3}, None]},
        "note": "café ☃",
        "flag": False,
        "ratio": 0.25,
    }
    desc, events = _execute(ctx, sfn, sm_arn, sm_name, input=json.dumps(payload))
    entered = _entered(events)
    assert [name for name, _ in entered] == ["Entry", "Report"], (
        f"states entered {[name for name, _ in entered]!r}, expected Entry then Report"
    )
    assert entered[0][1] == payload, (
        f"the StartAt state received {entered[0][1]!r}, expected the execution input {payload!r}"
    )
    assert entered[1][1] == {"replaced": True}, (
        f"the second state received {entered[1][1]!r}, expected the StartAt state's result"
    )
    assert json.loads(desc["output"]) == {"previous": {"replaced": True}, "original": payload}, (
        f"execution output {desc['output']!r} does not carry the replaced input and the original"
    )
    assert json.loads(desc["input"]) == payload, (
        f"DescribeExecution input {desc['input']!r} differs from what was started"
    )

    bare_desc, bare_events = _execute(ctx, sfn, sm_arn, sm_name)
    bare_entered = _entered(bare_events)
    assert bare_entered and bare_entered[0] == ("Entry", {}), (
        f"with no input the StartAt state received {bare_entered[:1]!r}, expected ('Entry', {{}})"
    )
    assert json.loads(bare_desc["output"]) == {"previous": {"replaced": True}, "original": {}}, (
        f"with no input the output is {bare_desc['output']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
