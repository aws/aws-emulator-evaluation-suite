"""async-express-start-returns-while-workflow-still-waits."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-express-start-returns-while-workflow-still-waits"
GROUP = "executions"
SERVICES = ["stepfunctions"]

_SFN_TAGS = [{"key": "sim2real", "value": CHECK}]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _machine(ctx, sfn, name: str, definition: dict, role_arn: str, kind: str,
             made: list) -> str:
    """CreateStateMachine retried while the new role is not yet assumable; deletion registered."""
    arn = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(name=name, definition=json.dumps(definition),
                                           roleArn=role_arn, type=kind,
                                           tags=_SFN_TAGS)["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    made.append(arn)
    return arn


def _all_gone(sfn, arns: list, budget_s: float) -> None:
    """Wait until every deleted machine no longer describes, so the role outlives them all."""
    deadline = time.monotonic() + budget_s
    pending = list(arns)
    while pending:
        still = []
        for arn in pending:
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
                still.append(arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
        pending = still
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} state machine(s) still present {budget_s}s "
                                 "after their delete")
        if pending:
            time.sleep(2)


def _stop_if_running(sfn, execution_arn: str) -> None:
    """Stop the execution unless it has already ended."""
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn, cause="check teardown")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartExecution on an EXPRESS machine returns while the run is still waiting on a gate only
    the caller can open; the run then finishes and reports the executionArn that call returned.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/choosing-workflow-type.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    left = ctx.time_left()
    left = 300.0 if left is None else left

    role_name = ctx.unique_name("sim2real-sfnasync-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    partition = role_arn.split(":")[1]
    base = f"arn:{partition}:states:{ctx.region}:{ctx.account}"
    gate_name = ctx.unique_name("sim2real-sfnasync-gate-")
    marker_name = ctx.unique_name("sim2real-sfnasync-mark-")
    express_name = ctx.unique_name("sim2real-sfnasync-exp-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["states:DescribeExecution"],
             "Resource": [f"{base}:execution:{gate_name}:*"]},
            {"Effect": "Allow", "Action": ["states:StartExecution"],
             "Resource": [f"{base}:stateMachine:{marker_name}"]},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="gate-and-marker",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="gate-and-marker"),
        "NoSuchEntity"))

    gate_def = {"StartAt": "Hold",
                "States": {"Hold": {"Type": "Wait", "Seconds": 600, "End": True}}}
    marker_def = {"StartAt": "Record", "States": {"Record": {"Type": "Pass", "End": True}}}
    retry = [{"ErrorEquals": ["States.ALL"], "IntervalSeconds": 2, "MaxAttempts": 6,
              "BackoffRate": 1.5}]
    express_def = {
        "StartAt": "ReadGate",
        "States": {
            "ReadGate": {
                "Type": "Task",
                "Resource": f"arn:{partition}:states:::aws-sdk:sfn:describeExecution",
                "Parameters": {"ExecutionArn.$": "$.gateArn"},
                "ResultSelector": {"status.$": "$.Status"},
                "ResultPath": "$.gate",
                "Retry": retry,
                "Next": "GateOpen",
            },
            "GateOpen": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.gate.status", "StringEquals": "RUNNING",
                             "Next": "Pause"}],
                "Default": "Signal",
            },
            "Pause": {"Type": "Wait", "Seconds": 2, "Next": "ReadGate"},
            "Signal": {
                "Type": "Task",
                "Resource": f"arn:{partition}:states:::states:startExecution",
                "Parameters": {
                    "StateMachineArn": f"{base}:stateMachine:{marker_name}",
                    "Name.$": "$$.Execution.Name",
                    "Input": {"expressExecution.$": "$$.Execution.Id",
                              "gateStatus.$": "$.gate.status"},
                },
                "Retry": retry,
                "End": True,
            },
        },
    }
    machines: list = []
    # Registered before the machines, so it runs after every one of their deletes was sent.
    ctx.on_cleanup(lambda: _all_gone(sfn, machines, 240.0))
    gate_arn = _machine(ctx, sfn, gate_name, gate_def, role_arn, "STANDARD", machines)
    marker_arn = _machine(ctx, sfn, marker_name, marker_def, role_arn, "STANDARD", machines)
    express_arn = _machine(ctx, sfn, express_name, express_def, role_arn, "EXPRESS", machines)

    gate_run = sfn.start_execution(stateMachineArn=gate_arn)["executionArn"]
    ctx.on_cleanup(lambda g=gate_run: _stop_if_running(sfn, g))

    run_name = ctx.unique_name("run-")
    # A new role can be refused to the service for a while after the machine accepts it, so a
    # synchronous run against an already stopped gate is retried until the wiring works.
    warm = None
    for attempt in range(8):
        stopped_gate = sfn.start_execution(stateMachineArn=gate_arn)["executionArn"]
        sfn.stop_execution(executionArn=stopped_gate, cause="pre-opened gate")
        warm = sfn.start_sync_execution(stateMachineArn=express_arn,
                                        name=f"{run_name}-sync{attempt}",
                                        input=json.dumps({"gateArn": stopped_gate}))
        if warm["status"] != "FAILED" or warm.get("error") != "States.TaskFailed":
            break
        time.sleep(min(2 ** attempt, 15))  # poll-interval: waits out role trust propagation
    assert warm["status"] == "SUCCEEDED", (
        f"a synchronous run against an open gate ended {warm['status']!r}: {warm.get('error')!r}"
    )
    started = sfn.start_execution(stateMachineArn=express_arn, name=run_name,
                                  input=json.dumps({"gateArn": gate_run}))
    express_run = started["executionArn"]
    express_prefix = f"{base}:express:{express_name}:{run_name}:"
    assert express_run.startswith(express_prefix) and len(express_run) > len(express_prefix), (
        f"StartExecution returned executionArn of form {express_run.rsplit(':', 1)[0]!r}, "
        f"expected one under {express_prefix!r}"
    )
    assert started["startDate"].tzinfo is not None, (
        f"StartExecution returned startDate {started['startDate']!r} without a time zone"
    )

    # The express run cannot finish while the gate execution is RUNNING, so the call returned first.
    gate_status = sfn.describe_execution(executionArn=gate_run)["status"]
    assert gate_status == "RUNNING", f"the gate execution was {gate_status!r} before it was stopped"
    marker_run = f"{base}:execution:{marker_name}:{run_name}"
    early = _refusal(lambda: sfn.describe_execution(executionArn=marker_run))
    assert early == ("ExecutionDoesNotExist", f"Execution Does Not Exist: '{marker_run}'"), (
        f"while the gate was closed, the express run's marker answered {early!r}"
    )

    sfn.stop_execution(executionArn=gate_run, cause="open the gate")

    deadline = time.monotonic() + min(240.0, max(60.0, left - 90.0))
    marker = None
    while marker is None or marker["status"] == "RUNNING":
        try:
            marker = sfn.describe_execution(executionArn=marker_run)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
                raise
        if marker is not None and marker["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no finished marker execution after the gate opened: {marker!r}")
        time.sleep(2)
    assert marker["status"] == "SUCCEEDED", f"the marker execution ended {marker['status']!r}"
    recorded = json.loads(marker["input"])
    assert recorded == {"expressExecution": express_run, "gateStatus": "ABORTED"}, (
        f"the express run recorded gate status {recorded.get('gateStatus')!r} and "
        f"{'the' if recorded.get('expressExecution') == express_run else 'a different'} "
        f"execution id than StartExecution returned"
    )
    assert marker["startDate"] >= started["startDate"], (
        f"the marker started at {marker['startDate']!r}, before the express run's "
        f"startDate {started['startDate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
