"""jsonata-replace-non-string-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-replace-non-string-argument-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_STATE = "Rewrite"
_EXPR = "$replace($states.input.text, $states.input.find, $states.input.with)"
_EVAL_ERROR = "States.QueryEvaluationError"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """Wrap ``undo`` for cleanup: the named not-found codes mean gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_machine(sfn, arn, budget_s):
    """Delete the machine; finished once it is gone, or DELETING with no execution running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    limit = time.monotonic() + budget_s
    while True:
        try:
            phase = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            active = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Executions are the role's only users, so the role may be deleted once none run.
        if phase == "DELETING" and not active:
            return
        if time.monotonic() > limit:
            raise AssertionError(f"state machine {phase} with {len(active)} running execution(s)")
        time.sleep(2)


def _new_machine(ctx, sfn):
    """One STANDARD JSONata machine whose Pass state outputs the $replace expression."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-replace-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": _STATE,
        "States": {_STATE: {"Type": "Pass", "Output": "{% " + _EXPR + " %}", "End": True}},
    })
    name = ctx.unique_name("sim2real-sfn-replace-")
    backoff = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The service cannot assume a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 8.0)
    ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a, max(10.0, min(45.0, _time_left(ctx) - 5))))
    return arn


def _execute(ctx, sfn, machine, payload):
    """Start an execution with ``payload`` and return DescribeExecution once it has finished."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("replace-"), input=json.dumps(payload),
    )["executionArn"]
    limit = time.monotonic() + max(10.0, min(90.0, (_time_left(ctx) - 60) / 3))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc!r}")
        time.sleep(1)


def _signature_mismatch(position):
    """The evaluation message for a value that does not fit $replace's argument ``position``."""
    return (
        f"threw an error during evaluation. T0410: Argument {position} of function \"replace\" "
        "does not match function signature"
    )


def _assert_evaluation_failure(sfn, desc, label, reason):
    """The execution failed with States.QueryEvaluationError, its cause ending in ``reason``."""
    assert desc["status"] == "FAILED", (
        f"[{label}] a $replace argument of the wrong type must fail the execution; got "
        f"{desc['status']!r} output={desc.get('output')!r}"
    )
    assert desc.get("error") == _EVAL_ERROR, (
        f"[{label}] expected error {_EVAL_ERROR!r}, got {desc.get('error')!r} "
        f"(cause={desc.get('cause')!r})"
    )
    expected_cause = (
        f"An error occurred while executing the state '{_STATE}' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output' {reason}"
    )
    assert desc.get("cause") == expected_cause, f"[{label}] unexpected cause {desc.get('cause')!r}"
    assert desc.get("output") is None, f"[{label}] a failed execution carried output {desc.get('output')!r}"
    events = sfn.get_execution_history(executionArn=desc["executionArn"])["events"]
    types = [e["type"] for e in events]
    assert "PassStateExited" not in types, f"[{label}] the failing state must not exit; history {types!r}"
    failed = [e for e in events if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1, f"[{label}] expected one ExecutionFailed event; history {types!r}"
    detail = failed[0]["executionFailedEventDetails"]
    assert (detail.get("error"), detail.get("cause")) == (_EVAL_ERROR, expected_cause), (
        f"[{label}] ExecutionFailed carried {detail!r}"
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$replace in a JSONata state fails the execution with States.QueryEvaluationError (T0410)
    when its string or pattern has the wrong type, or yields undefined for a numeric replacement.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _new_machine(ctx, sfn)

    ok = _execute(ctx, sfn, machine, {"text": "1-2-1", "find": "1", "with": "one"})
    assert ok["status"] == "SUCCEEDED", (
        f"the all-string $replace must succeed; got {ok['status']!r} "
        f"error={ok.get('error')!r} cause={ok.get('cause')!r}"
    )
    assert json.loads(ok["output"]) == "one-2-one", (
        f"$replace('1-2-1', '1', 'one') must give 'one-2-one', got {ok['output']!r}"
    )

    numeric_text = _execute(ctx, sfn, machine, {"text": 121, "find": "1", "with": "one"})
    _assert_evaluation_failure(sfn, numeric_text, "number as the string", _signature_mismatch(1))

    boolean_find = _execute(ctx, sfn, machine, {"text": "1-2-1", "find": True, "with": "one"})
    _assert_evaluation_failure(sfn, boolean_find, "boolean as the pattern", _signature_mismatch(2))

    # A replacement that is neither a string nor a function yields no value at all.
    numeric_with = _execute(ctx, sfn, machine, {"text": "1-2-1", "find": "1", "with": 7})
    _assert_evaluation_failure(
        sfn, numeric_with, "number as the replacement", "returned nothing (undefined)."
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
