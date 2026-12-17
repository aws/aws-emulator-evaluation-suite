"""intrinsic-hash-non-string-or-lowercase-algorithm-fails-execution-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-hash-non-string-or-lowercase-algorithm-fails-execution-rejected"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_CALL = "States.Hash($.data, $.algorithm)"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx, cap_s: float) -> float:
    """Seconds to spend on one wait: at most ``cap_s`` and inside the check's own budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 20.0))


def _role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions on it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-hashalg-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST, Description=f"sim2real {CHECK}",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _retire_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and read it until it is gone or DELETING, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + _remaining(ctx, 120.0)
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("the state machine was still ACTIVE after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str) -> str:
    definition = {
        "StartAt": "Digest",
        "States": {
            "Digest": {"Type": "Pass", "Parameters": {"value.$": _CALL}, "Next": "Done"},
            "Done": {"Type": "Pass", "End": True},
        },
    }
    name = ctx.unique_name("sim2real-sfn-hashalg-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before the service may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _retire_machine(ctx, sfn, a))
    return arn


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _run_to_end(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and read it until it leaves RUNNING."""
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a))
    end = time.monotonic() + _remaining(ctx, 90.0)
    while True:
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > end:
            raise AssertionError(f"execution for {payload!r} never left RUNNING")
        time.sleep(1)


def _events(sfn, arn: str) -> list:
    out = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=arn):
        out.extend(page["events"])
    return out


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Hash with the algorithm 'SHA-256' read from the input digests the data, but a number,
    boolean or null algorithm, or the lowercase 'sha-256', fails the run with States.Runtime.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _machine(ctx, sfn, _role(ctx))
    data = "invoice 2041"

    ok = _run_to_end(ctx, sfn, machine_arn, {"data": data, "algorithm": "SHA-256"})
    assert ok["status"] == "SUCCEEDED", (
        f"the algorithm 'SHA-256' should succeed, got {ok['status']!r} "
        f"error={ok.get('error')!r} cause={ok.get('cause')!r}"
    )
    want = {"value": hashlib.sha256(data.encode("utf-8")).hexdigest()}
    got = json.loads(ok["output"])
    assert got == want, f"'SHA-256' over {data!r} should give {want!r}, got {got!r}"

    cause = (
        "An error occurred while executing the state 'Digest' (entered at the event id #2). "
        f"There was an error while evaluating the intrinsic function: {_CALL}. "
        "Invalid arguments in States.Hash"
    )
    for algorithm in (256, True, None, "sha-256"):
        bad = _run_to_end(ctx, sfn, machine_arn, {"data": data, "algorithm": algorithm})
        assert bad["status"] == "FAILED", (
            f"the algorithm {algorithm!r} should fail the execution, got {bad['status']!r} "
            f"output={bad.get('output')!r}"
        )
        assert (bad.get("error"), bad.get("cause")) == ("States.Runtime", cause), (
            f"the algorithm {algorithm!r}: expected States.Runtime with cause {cause!r}, got "
            f"{bad.get('error')!r} / {bad.get('cause')!r}"
        )
        assert bad.get("output") is None, (
            f"the failed run for {algorithm!r} produced {bad.get('output')!r}"
        )
        events = _events(sfn, bad["executionArn"])
        entered = [e["stateEnteredEventDetails"]["name"] for e in events
                   if e["type"] == "PassStateEntered"]
        exited = [e["stateExitedEventDetails"]["name"] for e in events
                  if e["type"] == "PassStateExited"]
        assert entered == ["Digest"], (
            f"for {algorithm!r} only 'Digest' should be entered, history entered {entered!r}"
        )
        assert exited == [], f"for {algorithm!r} no state should exit, history exited {exited!r}"
        assert events[-1]["type"] == "ExecutionFailed", (
            f"for {algorithm!r} the history should end in ExecutionFailed, "
            f"it ends in {events[-1]['type']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
