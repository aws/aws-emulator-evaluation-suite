"""array-unique-string-argument-fails-execution-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-unique-string-argument-fails-execution-rejected"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_STATE = "Collapse"
_CALL = "States.ArrayUnique($.tokens)"
_DEFINITION = {
    "StartAt": _STATE,
    "States": {
        _STATE: {"Type": "Pass", "Parameters": {"kept.$": _CALL}, "End": True},
    },
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _ignore_missing(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _new_machine(ctx, sfn, role_arn: str) -> str:
    """A STANDARD machine on the check's role, retried only while that role's trust propagates."""
    name = ctx.unique_name("sim2real-uniq-str-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            time.sleep(min(2.0 * 2 ** attempt, 12.0))
            continue
        ctx.on_cleanup(_ignore_missing(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                                       "StateMachineDoesNotExist"))
        return arn
    raise AssertionError(f"CreateStateMachine never accepted the new role: {last!r}")


def _execute(ctx, sfn, sm_arn: str, tokens) -> tuple[str, dict]:
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("tok-"),
        input=json.dumps({"tokens": tokens}),
    )["executionArn"]
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return exec_arn, desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution did not finish before the deadline: {desc['status']!r}")
        time.sleep(1.0)


def _events(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.ArrayUnique applied to a string instead of an array fails the execution with
    States.Runtime naming the call, while the same state given an array deduplicates it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-uniq-str-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    sm_arn = _new_machine(ctx, sfn, role_arn)

    _, good = _execute(ctx, sfn, sm_arn, ["x", "y", "x"])
    assert good["status"] == "SUCCEEDED", (
        f"ArrayUnique over an array must succeed, got {good['status']!r} cause={good.get('cause')!r}"
    )
    kept = json.loads(good["output"])["kept"]
    assert sorted(kept) == ["x", "y"], f"ArrayUnique(['x','y','x']) must keep x and y, got {kept!r}"

    bad_arn, bad = _execute(ctx, sfn, sm_arn, "x,y,x")
    assert bad["status"] == "FAILED", (
        f"ArrayUnique over a string must fail the execution, got {bad['status']!r} "
        f"output={bad.get('output')!r}"
    )
    history = _events(sfn, bad_arn)
    entered = [e["id"] for e in history if e["type"] == "PassStateEntered"
               and e["stateEnteredEventDetails"]["name"] == _STATE]
    assert len(entered) == 1, f"expected one PassStateEntered for {_STATE}, got {entered!r}"
    want = (
        "States.Runtime",
        f"An error occurred while executing the state '{_STATE}' (entered at the event id "
        f"#{entered[0]}). There was an error while evaluating the intrinsic function: "
        f"{_CALL}. Invalid arguments in States.ArrayUnique",
    )
    got = (bad.get("error"), bad.get("cause"))
    assert got == want, f"expected error and cause {want!r}, got {got!r}"

    exited = [e for e in history if e["type"] == "PassStateExited"]
    assert exited == [], f"the failing state must not exit, but history has {len(exited)} exit(s)"
    assert bad.get("output") is None, f"a failed execution returned output {bad.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
