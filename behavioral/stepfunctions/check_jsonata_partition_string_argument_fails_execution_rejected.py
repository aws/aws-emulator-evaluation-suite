"""jsonata-partition-string-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-partition-string-argument-fails-execution-rejected"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_TERMINAL_STATUSES = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_EXPR = "$partition($states.input.items, $states.input.size)"


def _teardown(undo, *not_found):
    """Run ``undo()``; anything but the named not-found codes is a failed delete and raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_machine(ctx, definition):
    """A STANDARD machine run by a role this check creates."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-partbad-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    for attempt in range(1, 11):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-partbad-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The trust policy of a just-created role propagates within seconds.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 10:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _stop_unfinished(sfn, exec_arn):
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _finish(ctx, machine_arn, payload):
    """Start an execution and return its DescribeExecution once it is terminal."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("x-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=exec_arn: _stop_unfinished(sfn, e), "ExecutionDoesNotExist"))
    left = ctx.time_left()
    limit = 120.0 if left is None else max(10.0, min(120.0, left - 30))
    deadline = time.monotonic() + limit
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _TERMINAL_STATUSES:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution not terminal after {limit:.0f}s: {desc['status']!r}")
        time.sleep(1)


def _history(sfn, exec_arn):
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """$partition given a string where it needs an array fails the execution with
    States.QueryEvaluationError, and the state never produces output; an array input succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Split",
        "States": {"Split": {"Type": "Pass", "Output": {"chunks": "{% " + _EXPR + " %}"},
                             "End": True}},
    }
    machine = _create_machine(ctx, definition)

    good = _finish(ctx, machine, {"items": ["a", "b", "c"], "size": 2})
    assert good["status"] == "SUCCEEDED", (
        f"an array argument must evaluate, got {good['status']!r} cause={good.get('cause')!r}"
    )
    assert json.loads(good["output"]) == {"chunks": [["a", "b"], ["c"]]}, (
        f"the array control produced {good.get('output')!r}"
    )

    bad = _finish(ctx, machine, {"items": "abc", "size": 2})
    assert bad["status"] == "FAILED", (
        f"a string first argument must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    assert bad.get("error") == "States.QueryEvaluationError", (
        f"the string argument failed with error {bad.get('error')!r}"
    )
    cause = bad.get("cause") or ""
    for fragment in ("'Split'", "'Output/chunks'", "partition"):
        assert fragment in cause, f"the failure cause omits {fragment!r}: {cause!r}"
    assert "output" not in bad, f"a failed execution must carry no output, got {bad['output']!r}"

    events = _history(sfn, bad["executionArn"])
    kinds = [e["type"] for e in events]
    assert "PassStateEntered" in kinds, f"the Pass state was never entered: {kinds!r}"
    assert "PassStateExited" not in kinds, f"the failing Pass state still exited: {kinds!r}"
    failed = [e for e in events if e["type"] == "ExecutionFailed"]
    assert len(failed) == 1, f"expected one ExecutionFailed event, history was {kinds!r}"
    details = failed[0]["executionFailedEventDetails"]
    assert (details.get("error"), details.get("cause")) == (bad.get("error"), bad.get("cause")), (
        f"the history's failure {details!r} differs from DescribeExecution's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
