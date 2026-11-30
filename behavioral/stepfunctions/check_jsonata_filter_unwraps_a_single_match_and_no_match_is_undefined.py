"""jsonata-filter-unwraps-a-single-match-and-no-match-is-undefined."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-filter-unwraps-a-single-match-and-no-match-is-undefined"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_MAY_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_SIFT = "Sift"
_NO_MATCH = "$filter($states.input.nums, function($v) { $v > 100 })"


def _raise_unless_gone(undo, *gone_codes):
    """A teardown that only treats the resource's own not-found codes as success."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _limit(ctx, most_s: float, least_s: float = 15.0) -> float:
    """Wait length derived from the runner's remaining time, within [least_s, most_s]."""
    left = ctx.time_left()
    if left is None:
        return most_s
    return max(least_s, min(most_s, left - 20.0))


def _discard(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it is gone or DELETING, before the role is deleted."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    deadline = time.monotonic() + _limit(ctx, 50.0, 10.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        # Its executions are terminal, so a machine marked DELETING no longer uses its role.
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError("the deleted machine still describes")
        time.sleep(2)


def _sift_machine(ctx, sfn, role_arn: str, output: dict) -> str:
    """A STANDARD JSONata machine with one Pass state emitting ``output``."""
    definition = json.dumps({
        "QueryLanguage": "JSONata",
        "StartAt": _SIFT,
        "States": {_SIFT: {"Type": "Pass", "Output": output, "End": True}},
    })
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfn-sift-"), definition=definition,
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # Until IAM propagates the new role, Step Functions reports it cannot assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _discard(ctx, sfn, a))
        return arn
    raise AssertionError("the execution role was never accepted")


def _terminal(ctx, sfn, machine_arn: str, payload: dict) -> tuple[dict, list]:
    """One execution, polled to a terminal status, with its full history."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("sift-"), input=json.dumps(payload),
    )["executionArn"]
    deadline = time.monotonic() + _limit(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("a one-Pass-state execution never left RUNNING")
        time.sleep(1)
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return desc, [event for page in pages for event in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """JSONata $filter returns a lone match as a bare value and an array only for two or more,
    sifts a scalar as one element, counts code points, and an unmatched field fails as undefined.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-sift-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_STATES_MAY_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_raise_unless_gone(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    lead = ctx.unique_name("lead-")
    tail = ctx.unique_name("tail-")
    payload = {"nums": [3, 8, 13], "words": [lead, "\U0001F600", "é", tail]}
    output = {
        "lone": "{% $filter($states.input.nums, function($v) { $v > 10 }) %}",
        "loneBoxed": "{% [$filter($states.input.nums, function($v) { $v > 10 })] %}",
        "several": "{% $filter($states.input.nums, function($v) { $v > 5 }) %}",
        "noneBoxed": "{% [" + _NO_MATCH + "] %}",
        "noneCount": "{% $count(" + _NO_MATCH + ") %}",
        "emptyBoxed": "{% [$filter([], function($v) { true })] %}",
        "scalar": "{% $filter(7, function($v) { $v = 7 }) %}",
        "oneChar": "{% $filter($states.input.words, function($v) { $length($v) = 1 }) %}",
        "first": "{% $filter($states.input.words, function($v, $i) { $i = 0 }) %}",
        "bigArray": "{% $filter($states.input.words, function($v, $i, $a) "
                    "{ $count($a) = 4 and $i = 3 }) %}",
    }
    sift = _sift_machine(ctx, sfn, role_arn, output)
    empty = _sift_machine(ctx, sfn, role_arn, {"none": "{% " + _NO_MATCH + " %}"})

    desc, events = _terminal(ctx, sfn, sift, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    want = {
        "lone": 13,
        "loneBoxed": [13],
        "several": [8, 13],
        "noneBoxed": [],
        "noneCount": 0,
        "emptyBoxed": [],
        "scalar": 7,
        "oneChar": ["\U0001F600", "é"],
        "first": lead,
        "bigArray": tail,
    }
    for key, expected in want.items():
        assert got.get(key) == expected, f"{output[key]} gave {got.get(key)!r}, expected {expected!r}"
    exited = [e["stateExitedEventDetails"] for e in events if e["type"] == "PassStateExited"]
    assert len(exited) == 1 and json.loads(exited[0]["output"]) == got, (
        f"history state output {exited!r} does not match the execution output"
    )

    miss, miss_events = _terminal(ctx, sfn, empty, payload)
    expected_cause = (
        f"An error occurred while executing the state '{_SIFT}' (entered at the event id #2). "
        f"The JSONata expression '{_NO_MATCH}' specified for the field 'Output/none' returned "
        f"nothing (undefined)."
    )
    assert miss["status"] == "FAILED", f"an unmatched $filter field ended {miss['status']!r}"
    assert (miss.get("error"), miss.get("cause")) == ("States.QueryEvaluationError", expected_cause), (
        f"unmatched $filter failed with error={miss.get('error')!r} cause={miss.get('cause')!r}"
    )
    kinds = [e["type"] for e in miss_events]
    assert kinds == ["ExecutionStarted", "PassStateEntered", "EvaluationFailed", "ExecutionFailed"], (
        f"history of the unmatched $filter execution was {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
