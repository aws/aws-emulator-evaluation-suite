"""map-items-path-on-array-input-fails-reference-path-conflict-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-items-path-on-array-input-fails-reference-path-conflict-rejected"
GROUP = "map_state"
SERVICES = ["stepfunctions"]

# A deleted state machine reads DELETING for a while; cleanup waits at most this long so the
# role delete after it still fits the cleanup chain's budget.
_CLEANUP_WAIT_S = 40.0
_ERROR = "States.ReferencePathConflict"
_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _undo(fn, *gone: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _retire(sfn, arns: list, budget_s: float) -> None:
    """Delete each machine, then poll until all read absent, so their role outlives them."""
    for arn in arns:
        try:
            sfn.delete_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                raise
    deadline = time.monotonic() + budget_s
    pending = list(arns)
    while True:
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
            return
        if time.monotonic() > deadline:
            names = [a.rsplit(":", 1)[1] for a in pending]
            raise AssertionError(f"deleted state machines still read present: {names!r}")
        time.sleep(2)


def _once_retired(sfn, machines: list, undo):
    """Run ``undo`` only after every machine reads absent; raise and keep it otherwise."""

    def run_after() -> None:
        _retire(sfn, machines, 0.0)
        undo()

    return run_after


def _create(ctx, sfn, role_arn: str, states: dict, made: list) -> str:
    name = ctx.unique_name("sim2real-sfn-rpc-")
    body = json.dumps({"StartAt": "Spread", "States": states})
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=body, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # The fresh role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(2)
            continue
        made.append(arn)
        ctx.on_cleanup(_undo(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}",
            arn,
        ), f"state machine ARN has an unexpected shape: {arn!r}"
        return arn
    raise AssertionError("CreateStateMachine was never attempted")


def _run(ctx, sfn, machine_arn: str, payload) -> dict:
    started = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))
    exec_arn = started["executionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:[^:]+:[0-9a-f-]{{36}}",
        exec_arn,
    ), f"execution ARN has an unexpected shape: {exec_arn!r}"
    left = ctx.time_left()
    stop = time.monotonic() + max(30.0, (240.0 if left is None else left) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution stayed {desc['status']!r} past its deadline")
        time.sleep(1)


def _events(sfn, exec_arn: str) -> list:
    out = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn):
        out.extend(page["events"])
    return out


def _spread(catch: list | None) -> dict:
    # An item "rotten" fails its iteration with a custom error; any other item passes through.
    state = {
        "Type": "Map",
        "InputPath": "$.input",
        "ItemsPath": "$.items",
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "INLINE"},
            "StartAt": "Sort",
            "States": {
                "Sort": {
                    "Type": "Choice",
                    "Choices": [{"Variable": "$", "StringEquals": "rotten", "Next": "Spoil"}],
                    "Default": "Echo",
                },
                "Spoil": {"Type": "Fail", "Error": "Fruit.Rotten", "Cause": "spoiled item"},
                "Echo": {"Type": "Pass", "End": True},
            },
        },
        "End": True,
    }
    if catch is None:
        return {"Spread": state}
    state["Catch"] = catch
    return {
        "Spread": state,
        "Caught": {"Type": "Pass", "Result": {"recovered": "yes"}, "End": True},
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Map ItemsPath that names a field of an array input fails the run with
    States.ReferencePathConflict before any iteration starts, past a Catch naming that error.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-inline.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-rpc-")
    made: list = []
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(_once_retired(sfn, made, lambda: iam.delete_role(RoleName=role_name)),
                         "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"role ARN has an unexpected shape: {role_arn!r}"
    ctx.on_cleanup(lambda: _retire(sfn, made, _CLEANUP_WAIT_S))

    bare = _create(ctx, sfn, role_arn, _spread(None), made)

    # Legal neighbour: the same machine with an object input that has the items field.
    ok = _run(ctx, sfn, bare, {"input": {"items": ["A", "A"]}})
    assert ok["status"] == "SUCCEEDED", f"the control run ended {ok['status']!r}: {ok!r}"
    assert json.loads(ok["output"]) == ["A", "A"], f"control output was {ok['output']!r}"

    failed = _run(ctx, sfn, bare, {"input": ["A", "A"]})
    seen_fail = {
        "status": failed["status"],
        "error": failed.get("error"),
        "cause": failed.get("cause"),
        "output": failed.get("output"),
    }
    want_fail = {
        "status": "FAILED",
        "error": _ERROR,
        "cause": 'Unable to apply step "items" to input ["A","A"]',
        "output": None,
    }
    assert seen_fail == want_fail, f"the uncaught run ended {seen_fail!r}, expected {want_fail!r}"
    fail_events = _events(sfn, failed["executionArn"])
    fail_types = [e["type"] for e in fail_events]
    want_types = ["ExecutionStarted", "MapStateEntered", "ExecutionFailed"]
    assert fail_types == want_types, f"uncaught history was {fail_types!r}, expected {want_types!r}"
    last = fail_events[-1]["executionFailedEventDetails"]
    assert last == {"error": _ERROR, "cause": want_fail["cause"]}, (
        f"ExecutionFailed details were {last!r}"
    )

    caught_arn = _create(ctx, sfn, role_arn, _spread([
        {"ErrorEquals": [_ERROR], "ResultPath": None, "Next": "Caught"},
        {"ErrorEquals": ["Fruit.Rotten"], "ResultPath": None, "Next": "Caught"},
    ]), made)
    # The catchers are live: a failed iteration is caught and the run ends in Caught.
    spoiled = _run(ctx, sfn, caught_arn, {"input": {"items": ["rotten"]}})
    assert spoiled["status"] == "SUCCEEDED", (
        f"a caught iteration failure ended the run {spoiled['status']!r}: {spoiled.get('error')!r}"
    )
    assert spoiled["output"] == '{"recovered":"yes"}', f"caught output was {spoiled['output']!r}"
    caught = _run(ctx, sfn, caught_arn, {"input": ["A", "A"]})
    seen_caught = {k: caught.get(k) for k in ("status", "error", "cause", "output")}
    assert seen_caught == want_fail, (
        f"the run whose Map catches {_ERROR} ended {seen_caught!r}, expected {want_fail!r}"
    )
    caught_types = [e["type"] for e in _events(sfn, caught["executionArn"])]
    assert caught_types == want_types, (
        f"history with the catcher was {caught_types!r}, expected {want_types!r}"
    )

    left = ctx.time_left()
    _retire(sfn, made, max(60.0, (240.0 if left is None else left) - 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
