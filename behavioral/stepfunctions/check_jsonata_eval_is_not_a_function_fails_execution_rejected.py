"""jsonata-eval-is-not-a-function-fails-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-eval-is-not-a-function-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_EVAL_EXPR = "$eval($states.input.text)"
_PARSE_EXPR = "$parse($states.input.text)"

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Route",
    "States": {
        "Route": {
            "Type": "Choice",
            "Choices": [{"Condition": "{% $states.input.useEval %}", "Next": "Evaluate"}],
            "Default": "Parse",
        },
        "Evaluate": {"Type": "Pass", "Output": "{% " + _EVAL_EXPR + " %}", "End": True},
        "Parse": {"Type": "Pass", "Output": "{% " + _PARSE_EXPR + " %}", "End": True},
    },
}


def _machine_arn_pattern(ctx, name: str) -> str:
    """The full shape of this account's state machine ARN for ``name`` in the run's Region."""
    return (rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":stateMachine:{re.escape(name)}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_role_once_machines_gone(iam, sfn, role_name: str, machines: list) -> None:
    """Delete the role only after every state machine using it reads as gone."""
    # A deleted state machine stays readable, DELETING, for a while after the call returns.
    deadline = time.monotonic() + 240
    pending = list(machines)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                continue
            still.append(arn)
        pending = still
        if not pending:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} state machine(s) still readable 240 s after DeleteStateMachine;"
                " the role is kept"
            )
        time.sleep(2)
    iam.delete_role(RoleName=role_name)


def _machine(ctx, sfn, iam) -> str:
    role_name = ctx.unique_name("sim2real-behav-sfn-eval-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(_teardown(
        lambda n=role_name, m=machines: _delete_role_once_machines_gone(iam, sfn, n, m),
        "NoSuchEntity",
    ))
    if not re.fullmatch(rf"arn:[^:]+:iam::{re.escape(ctx.account)}:role/{re.escape(role_name)}",
                        role_arn):
        raise AssertionError(f"CreateRole returned {role_arn!r}, not this account's role ARN")
    name = ctx.unique_name("sim2real-behav-sfn-eval-")
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A role created moments ago is refused until IAM lets states.amazonaws.com assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                 "StateMachineDoesNotExist"))
        machines.append(arn)
        if not re.fullmatch(_machine_arn_pattern(ctx, name), arn):
            raise AssertionError(f"CreateStateMachine returned {arn!r}, not the ARN of {name!r}")
        return arn
    raise AssertionError("unreachable: the create loop returns or raises")


def _run_to_end(ctx, sfn, arn: str, payload: dict) -> tuple[dict, list]:
    exec_arn = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    machine_name = arn.rsplit(":", 1)[1]
    want_exec = (rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                 rf":execution:{re.escape(machine_name)}:[^:]+")
    if not re.fullmatch(want_exec, exec_arn):
        raise AssertionError(f"StartExecution returned {exec_arn!r}, not an execution ARN of"
                             f" {machine_name!r}")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {desc!r}")
        time.sleep(1)
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        events.extend(page["events"])
    return desc, events


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$eval is not available to JSONata in a state machine: calling it fails the execution with
    States.QueryEvaluationError (T1006), while $parse on the same text succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    arn = _machine(ctx, sfn, iam)
    text = json.dumps({"n": [1, 2], "s": "ok"})

    ok, ok_events = _run_to_end(ctx, sfn, arn, {"useEval": False, "text": text})
    assert ok["status"] == "SUCCEEDED", (
        f"the $parse control ended {ok['status']!r}: {ok.get('error')!r} {ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == json.loads(text), (
        f"$parse returned {ok['output']!r}, expected the parsed value of {text!r}"
    )
    ok_entered = [e["stateEnteredEventDetails"]["name"] for e in ok_events
                  if "stateEnteredEventDetails" in e]
    assert ok_entered == ["Route", "Parse"], f"control entered states {ok_entered!r}"

    bad, bad_events = _run_to_end(ctx, sfn, arn, {"useEval": True, "text": text})
    assert bad["status"] == "FAILED", (
        f"calling $eval ended {bad['status']!r} with output {bad.get('output')!r}, expected FAILED"
    )
    entered_ids = {e["stateEnteredEventDetails"]["name"]: e["id"] for e in bad_events
                   if "stateEnteredEventDetails" in e}
    assert "Evaluate" in entered_ids, f"the failing run never entered Evaluate: {entered_ids!r}"
    got = (bad.get("error"), bad.get("cause"))
    want = (
        "States.QueryEvaluationError",
        "An error occurred while executing the state 'Evaluate' (entered at the event id"
        f" #{entered_ids['Evaluate']}). The JSONata expression '{_EVAL_EXPR}' specified for the"
        " field 'Output' threw an error during evaluation. T1006: Attempted to invoke a"
        " non-function",
    )
    assert got == want, f"$eval failure was {got!r}, expected {want!r}"
    assert bad.get("output") is None, f"a failed execution carried output {bad.get('output')!r}"

    entered = [e["stateEnteredEventDetails"]["name"] for e in bad_events
               if "stateEnteredEventDetails" in e]
    exited = [e["stateExitedEventDetails"]["name"] for e in bad_events
              if "stateExitedEventDetails" in e]
    assert entered == ["Route", "Evaluate"], f"failing run entered states {entered!r}"
    assert "Evaluate" not in exited, f"the $eval state reported an exit: {exited!r}"
    failed = [e["executionFailedEventDetails"] for e in bad_events
              if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1, f"history holds {len(failed)} ExecutionFailed events"
    assert (failed[0].get("error"), failed[0].get("cause")) == want, (
        f"history recorded the failure as {failed[0]!r}, expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
