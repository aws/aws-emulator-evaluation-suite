"""jsonata-random-string-seed-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-random-string-seed-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_DRAW = "$random($states.input.seed)"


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


def _standard_workflow(ctx, definition):
    """Create the workflow and its role; the create is retried while the new role propagates."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-seed-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ROLE_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-seed-"), definition=json.dumps(definition),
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


def _outcome(ctx, sm_arn, payload):
    """One execution to its terminal DescribeExecution answer."""
    sfn = ctx.client("stepfunctions")
    ex_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=ex_arn)
        if desc["status"] != "RUNNING":
            return desc
        assert time.monotonic() < deadline, f"execution stayed RUNNING: {desc!r}"
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$random given a string seed fails the execution with States.QueryEvaluationError and no
    output, while an integer seed from the same field yields a repeatable number in [0, 1).

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    definition = {"QueryLanguage": "JSONata", "StartAt": "Draw", "States": {"Draw": {
        "Type": "Pass", "End": True,
        "Output": "{% " + _DRAW + " %}",
    }}}
    sm_arn = _standard_workflow(ctx, definition)

    runs = [_outcome(ctx, sm_arn, {"seed": 314}) for _ in range(2)]
    for ok in runs:
        assert ok["status"] == "SUCCEEDED", (
            f"an integer seed must evaluate, got {ok['status']!r} cause={ok.get('cause')!r}"
        )
    draws = [json.loads(ok["output"]) for ok in runs]
    assert draws[0] == draws[1], f"one seed must give one number in every execution, got {draws!r}"
    value = draws[0]
    assert isinstance(value, float) and 0 <= value < 1, f"$random must return 0 <= n < 1: {value!r}"

    bad = _outcome(ctx, sm_arn, {"seed": "314"})
    assert bad["status"] == "FAILED", (
        f"a string seed must fail the execution, got {bad['status']!r} output={bad.get('output')!r}"
    )
    want_cause = (
        "An error occurred while executing the state 'Draw' (entered at the event id #2). "
        f"The JSONata expression '{_DRAW}' specified for the field 'Output' threw an error "
        'during evaluation. T0410: Argument 1 of function "random" does not match '
        "function signature"
    )
    assert (bad.get("error"), bad.get("cause")) == ("States.QueryEvaluationError", want_cause), (
        f"unexpected failure: error={bad.get('error')!r} cause={bad.get('cause')!r}"
    )
    assert bad.get("output") is None, f"a failed draw must leave no output, got {bad.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
