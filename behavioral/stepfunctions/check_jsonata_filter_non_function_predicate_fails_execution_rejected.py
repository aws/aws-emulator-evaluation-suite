"""jsonata-filter-non-function-predicate-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-filter-non-function-predicate-fails-execution-rejected"
GROUP = "jsonata_functions"
SERVICES = ["stepfunctions"]

_FINISHED = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_EXPR = (
    "$filter($states.input.values, $exists($states.input.predicate)"
    " ? $states.input.predicate : function($v) { $v > 2 })"
)


def _wait_budget(ctx, cap_s: float) -> float:
    """A wait bounded by the runner's remaining time, never below a floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 30.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx) -> str:
    """A role Step Functions may assume; a machine of Pass states needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnfilter-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "states.amazonaws.com"}}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and confirm it left ACTIVE before its role is removed."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(15):
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # With every execution finished, DELETING runs no workflow that still assumes the role.
        if status == "DELETING":
            return
        time.sleep(2)
    raise AssertionError(f"state machine still {status!r} after its delete")


def _make_machine(ctx, sfn, role_arn: str, definition: dict) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-sfnfilter-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution and poll DescribeExecution until it finishes."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _FINISHED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _event_types(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e["type"] for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """JSONata $filter given a number where its function argument belongs fails the execution with
    States.QueryEvaluationError, while the same state with a lambda predicate keeps matching items.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Select",
        "States": {
            "Select": {"Type": "Pass", "Output": "{% " + _EXPR + " %}", "Next": "Done"},
            "Done": {"Type": "Succeed"},
        },
    }
    machine = _make_machine(ctx, sfn, role_arn, definition)

    good = _execute(ctx, sfn, machine, {"values": [1, 4, 2, 3, 7]})
    assert good["status"] == "SUCCEEDED", (
        f"the lambda predicate must succeed, got {good['status']!r} cause={good.get('cause')!r}"
    )
    kept = json.loads(good["output"])
    assert kept == [4, 3, 7], f"$filter must keep items above 2 in input order, got {kept!r}"

    bad = _execute(ctx, sfn, machine, {"values": [1, 4, 2, 3, 7], "predicate": 5})
    assert bad["status"] == "FAILED", (
        f"a numeric predicate must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    assert bad.get("error") == "States.QueryEvaluationError", (
        f"expected States.QueryEvaluationError, got {bad.get('error')!r}"
    )
    assert bad.get("cause") == (
        "An error occurred while executing the state 'Select' (entered at the event id #2). "
        f"The JSONata expression '{_EXPR}' specified for the field 'Output' threw an error "
        "during evaluation. T0410: Argument 2 of function \"filter\" does not match function "
        "signature"
    ), f"unexpected cause {bad.get('cause')!r}"
    assert "output" not in bad, f"a failed execution must carry no output, got {bad['output']!r}"

    types = _event_types(sfn, bad["executionArn"])
    assert "PassStateExited" not in types and "SucceedStateEntered" not in types, (
        f"the failing Select state must neither exit nor reach Done, history was {types!r}"
    )
    assert types[-1] == "ExecutionFailed", f"history must end in ExecutionFailed, got {types!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
