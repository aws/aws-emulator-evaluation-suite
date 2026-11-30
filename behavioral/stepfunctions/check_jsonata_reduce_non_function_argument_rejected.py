"""jsonata-reduce-non-function-argument-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-reduce-non-function-argument-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_FOLD = "$reduce($states.input.values, $states.input.step)"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deploy(ctx, definition):
    """A STANDARD state machine on a role made here, retried while the role propagates."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-reduce-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST_STATES,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-reduce-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _settle(ctx, sm_arn, payload):
    """Start an execution and return its DescribeExecution once it is no longer RUNNING."""
    sfn = ctx.client("stepfunctions")
    ex_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, f"execution never left RUNNING: {desc!r}"
        time.sleep(1)


def _event_types(ctx, ex_arn):
    """Every history event type of one execution, in order."""
    sfn = ctx.client("stepfunctions")
    types = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=ex_arn):
        types.extend(e["type"] for e in page["events"])
    return types


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$reduce given a number where its signature takes a function fails the execution with
    States.QueryEvaluationError and no output; the same fold over a lambda succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    definition = {"QueryLanguage": "JSONata", "StartAt": "Route", "States": {
        "Route": {"Type": "Choice", "Default": "Bad",
                  "Choices": [{"Condition": "{% $states.input.mode = 'lambda' %}",
                               "Next": "Good"}]},
        "Good": {"Type": "Pass", "End": True, "Output": {
            "sum": "{% $reduce($states.input.values, function($acc, $v){ $acc + $v }) %}",
            "seeded": "{% $reduce($states.input.values, function($acc, $v){ $acc + $v }, 100) %}",
        }},
        "Bad": {"Type": "Pass", "End": True, "Output": "{% " + _FOLD + " %}"},
    }}
    sm_arn = _deploy(ctx, definition)
    values = [3, 5, 7, 11]

    ok = _settle(ctx, sm_arn, {"mode": "lambda", "values": values})
    assert ok["status"] == "SUCCEEDED", (
        f"$reduce with a lambda must succeed, got {ok['status']!r} cause={ok.get('cause')!r}"
    )
    got = json.loads(ok["output"])
    assert got == {"sum": sum(values), "seeded": 100 + sum(values)}, (
        f"$reduce must fold {values!r} left to right, got {got!r}"
    )

    bad = _settle(ctx, sm_arn, {"mode": "number", "values": values, "step": 2})
    assert bad["status"] == "FAILED", (
        f"$reduce with a number as its function must fail, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    want_cause = (
        "An error occurred while executing the state 'Bad' (entered at the event id #4). "
        f"The JSONata expression '{_FOLD}' specified for the field 'Output' threw an error "
        'during evaluation. T0410: Argument 2 of function "reduce" does not match function '
        "signature"
    )
    assert (bad.get("error"), bad.get("cause")) == ("States.QueryEvaluationError", want_cause), (
        f"unexpected failure: error={bad.get('error')!r} cause={bad.get('cause')!r}"
    )
    assert bad.get("output") is None, f"a failed fold must leave no output, got {bad.get('output')!r}"
    history = _event_types(ctx, bad["executionArn"])
    assert "PassStateExited" not in history, (
        f"the failing Pass state must never exit, history was {history!r}"
    )
    assert history[-1] == "ExecutionFailed", f"history must end in ExecutionFailed: {history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
