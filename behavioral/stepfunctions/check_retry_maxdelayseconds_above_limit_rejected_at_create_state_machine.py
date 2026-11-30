"""retry-maxdelayseconds-above-limit-rejected-at-create-state-machine."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-maxdelayseconds-above-limit-rejected-at-create-state-machine"
GROUP = "error_handling"
SERVICES = ["stepfunctions"]

# MaxDelaySeconds must be greater than 0 and less than 31622401.
_LIMIT = 31622400
_FAULT = "Probe.Branch"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Parallel retrier with MaxDelaySeconds one past its 31622400 ceiling is refused by
    CreateStateMachine and leaves no state machine; at the ceiling it is stored and retries.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _execution_role(ctx)

    good_name = ctx.unique_name("sim2real-sfn-mdl-ok-")
    good_arn = _create_machine(ctx, sfn, good_name, _definition(_LIMIT), role_arn)
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=good_arn)["definition"])
    kept = stored["States"]["Fan"]["Retry"][0].get("MaxDelaySeconds")
    assert kept == _LIMIT, (
        f"the accepted definition must keep MaxDelaySeconds={_LIMIT}; read back {kept!r}"
    )

    # The ceiling-valued retrier still runs: one failure, one retry, then the error surfaces.
    exec_arn = _start(ctx, sfn, good_arn)
    final = _terminal(ctx, sfn, exec_arn)
    assert (final["status"], final.get("error")) == ("FAILED", _FAULT), (
        f"the execution must fail with the branch error {_FAULT!r} once its retry is spent; got "
        f"status={final['status']!r} error={final.get('error')!r}"
    )
    entered = _count(sfn, exec_arn, "FailStateEntered")
    assert entered == 2, (
        f"MaxAttempts=1 must run the branch twice (first try plus one retry); the Fail state "
        f"was entered {entered} times"
    )

    bad_name = ctx.unique_name("sim2real-sfn-mdl-bad-")
    bad_arn = good_arn[: -len(good_name)] + bad_name
    # Registered first: a target that wrongly accepts the definition still gets it deleted.
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, bad_arn), "StateMachineDoesNotExist"))
    got = _refusal(lambda: sfn.create_state_machine(
        name=bad_name, definition=_definition(_LIMIT + 1), roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}]))
    want = (
        "InvalidDefinition",
        "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: "
        f"Maximum value is {_LIMIT} at /States/Fan/Retry[0]/MaxDelaySeconds'",
    )
    assert got == want, f"MaxDelaySeconds={_LIMIT + 1} must be refused as {want!r}; got {got!r}"

    missing = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=bad_arn))
    assert missing == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{bad_arn}'"), (
        f"the refused definition must leave no state machine behind; describe answered {missing!r}"
    )


def _definition(max_delay: int) -> str:
    """One Parallel state whose single branch always fails, retried once after one second."""
    branch = {"StartAt": "Boom",
              "States": {"Boom": {"Type": "Fail", "Error": _FAULT, "Cause": "branch fails"}}}
    retrier = {"ErrorEquals": [_FAULT], "IntervalSeconds": 1, "MaxAttempts": 1,
               "BackoffRate": 2.0, "MaxDelaySeconds": max_delay}
    return json.dumps({"StartAt": "Fan", "States": {"Fan": {
        "Type": "Parallel", "Branches": [branch], "Retry": [retrier], "End": True}}})


def _refusal(call):
    """The (code, message) a call is refused with; an accepted call raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _execution_role(ctx) -> str:
    """A role only Step Functions may assume; Parallel and Fail states need no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-mdl-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str) -> None:
    """Delete, then wait until describe reports DELETING or not found, so its role outlives it.

    A deleted state machine can stay DELETING for minutes; it never runs again in that status.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(15):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 30 s after DeleteStateMachine")


def _create_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried with backoff only while the new role is not yet assumable."""
    pause = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(lambda a=arn: _delete_machine(sfn, a))
        return arn
    raise AssertionError("CreateStateMachine retries ended without a result")


def _start(ctx, sfn, machine_arn: str) -> str:
    arn = sfn.start_execution(stateMachineArn=machine_arn, input="{}")["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a))
    return arn


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _terminal(ctx, sfn, arn: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 10.0)))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline; last read {desc!r}")
        time.sleep(1)


def _count(sfn, arn: str, event_type: str) -> int:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return sum(1 for page in pages for e in page["events"] if e["type"] == event_type)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
