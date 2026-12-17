"""jsonata-partition-negative-chunk-size-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-partition-negative-chunk-size-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_CHUNKS = "$partition($states.input.rows, $states.input.width)"
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _undo_or_absent(fn, missing):
    """Wrap a delete so only its own ``missing`` code counts as already done."""
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return call


def _chunking_workflow(ctx):
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-negchunk-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_ASSUME,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo_or_absent(lambda n=role_name: iam.delete_role(RoleName=n),
                                   "NoSuchEntity"))
    doc = json.dumps({"QueryLanguage": "JSONata", "StartAt": "Chunk", "States": {"Chunk": {
        "Type": "Pass", "Output": {"chunks": "{% " + _CHUNKS + " %}"}, "End": True}}})
    for n in range(1, 11):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-negchunk-"), definition=doc, roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # CreateStateMachine is refused until IAM lets the service assume the new role.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or n == 10:
                raise
            time.sleep(2)
    ctx.on_cleanup(_undo_or_absent(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                   "StateMachineDoesNotExist"))
    return arn


def _settled(ctx, workflow, doc):
    """Terminal DescribeExecution of one run, plus the history event types it recorded."""
    sfn = ctx.client("stepfunctions")
    run_arn = sfn.start_execution(stateMachineArn=workflow, input=json.dumps(doc))["executionArn"]
    remaining = ctx.time_left()
    poll_budget_s = 90.0 if remaining is None else max(15.0, min(90.0, remaining - 30))
    stop_at = time.monotonic() + poll_budget_s
    desc = sfn.describe_execution(executionArn=run_arn)
    while desc["status"] == "RUNNING":
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution did not finish within {poll_budget_s:.0f}s")
        time.sleep(1)
        desc = sfn.describe_execution(executionArn=run_arn)
    history = [e for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=run_arn) for e in page["events"]]
    return desc, history


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$partition with a chunk size of -1 fails the execution with States.QueryEvaluationError
    and no output, while the legal neighbour size 1 yields one single-element chunk per item.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    rows = ["north", "south", "east"]
    workflow = _chunking_workflow(ctx)

    ok, ok_history = _settled(ctx, workflow, {"rows": rows, "width": 1})
    assert ok["status"] == "SUCCEEDED", (
        f"size 1 must evaluate; status={ok['status']!r} cause={ok.get('cause')!r}"
    )
    got = json.loads(ok["output"])
    assert got == {"chunks": [[r] for r in rows]}, f"size 1 chunked {rows!r} as {got!r}"
    assert "PassStateExited" in [e["type"] for e in ok_history], "the control never left Chunk"

    bad, bad_history = _settled(ctx, workflow, {"rows": rows, "width": -1})
    want_cause = (
        "An error occurred while executing the state 'Chunk' (entered at the event id #2). "
        f"The JSONata expression '{_CHUNKS}' specified for the field 'Output/chunks' threw an "
        "error during evaluation. D3137: Second argument must be zero or greater"
    )
    assert (bad["status"], bad.get("error"), bad.get("cause")) == (
        "FAILED", "States.QueryEvaluationError", want_cause
    ), f"size -1: status={bad['status']!r} error={bad.get('error')!r} cause={bad.get('cause')!r}"
    assert bad.get("output") is None, f"size -1 left output {bad.get('output')!r}"
    types = [e["type"] for e in bad_history]
    assert "PassStateExited" not in types, f"size -1 still exited the state: {types!r}"
    assert types[-1] == "ExecutionFailed", f"history did not end in ExecutionFailed: {types!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
