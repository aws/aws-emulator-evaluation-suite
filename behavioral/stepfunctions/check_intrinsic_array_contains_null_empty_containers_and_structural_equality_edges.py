"""intrinsic-array-contains-null-empty-containers-and-structural-equality-edges."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-array-contains-null-empty-containers-and-structural-equality-edges"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_TAG = {"Key": "sim2real", "Value": CHECK}


def _seconds_left(ctx, fallback: float) -> float:
    """What remains of the runner's budget for this wait, keeping a small margin."""
    left = ctx.time_left()
    return fallback if left is None else max(5.0, min(fallback, left - 5.0))


def _forgiving(call, *gone: str):
    """Run ``call`` in cleanup; only the codes in ``gone`` mean the resource is already deleted."""
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _assumable_role(ctx, holders: list) -> str:
    """A role only Step Functions may assume; its states call no service.

    Its teardown deletes it only once every machine in ``holders`` reads as gone.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-ac-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_forgiving(lambda: _drop_role(ctx, iam, name, holders), "NoSuchEntity"))
    return arn


def _gone(sfn, arn: str) -> bool:
    """True once DescribeStateMachine no longer finds ``arn``."""
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return True
        raise
    return False


def _drop_role(ctx, iam, name: str, holders: list) -> None:
    """Delete the role after every machine made with it is gone; raise rather than delete early."""
    sfn = ctx.client("stepfunctions")
    stop_at = time.monotonic() + _seconds_left(ctx, 240.0)
    while not all(_gone(sfn, arn) for arn in holders):
        if time.monotonic() > stop_at:
            raise AssertionError("role kept: a state machine made with it is still deleting")
        time.sleep(2)
    iam.delete_role(RoleName=name)


def _retire_machine(ctx, sfn, arn: str) -> None:
    """Stop any open execution, delete the machine, and poll until it reads as missing."""
    for page in sfn.get_paginator("list_executions").paginate(
            stateMachineArn=arn, statusFilter="RUNNING"):
        for ex in page["executions"]:
            sfn.stop_execution(executionArn=ex["executionArn"])
    sfn.delete_state_machine(stateMachineArn=arn)
    stop_at = time.monotonic() + _seconds_left(ctx, 240.0)
    while not _gone(sfn, arn):
        if time.monotonic() > stop_at:
            raise AssertionError("the state machine still describes after its deletion")
        time.sleep(2)


def _machine(ctx, sfn, name: str, definition: dict, role_arn: str, holders: list) -> str:
    """Create the machine, retrying while IAM has not yet made the new role assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
            continue
        holders.append(arn)
        ctx.on_cleanup(_forgiving(lambda a=arn: _retire_machine(ctx, sfn, a),
                                  "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("CreateStateMachine never accepted the new role")


def _finish(ctx, sfn, machine_arn: str, run_name: str, payload: dict) -> dict:
    """Start one named execution and poll DescribeExecution until it reaches a terminal status."""
    arn = sfn.start_execution(stateMachineArn=machine_arn, name=run_name,
                              input=json.dumps(payload))["executionArn"]
    stop_at = time.monotonic() + _seconds_left(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > stop_at:
            raise AssertionError(f"the execution stayed {desc['status']!r} past its wait")
        time.sleep(1)


def _history(sfn, execution_arn: str) -> list:
    """Every event of one execution, across pages."""
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        events.extend(page["events"])
    return events


_PROBES = {
    "nullInNulls": ("$.nulls", "$.nothing"),
    "blankInBlanks": ("$.blanks", "$.blank"),
    "emptyArrayInArrays": ("$.holders", "$.noItems"),
    "emptyObjectInObjects": ("$.boxes", "$.noKeys"),
    "sameArray": ("$.pairs", "$.pair"),
    "reorderedArray": ("$.pairs", "$.flipped"),
    "sameKeyOrder": ("$.records", "$.copy"),
    "reorderedKeys": ("$.records", "$.shuffled"),
    "reorderedPlainKeys": ("$.plain", "$.plainShuffled"),
    "sameCase": ("$.upper", "$.upperLetter"),
    "otherCase": ("$.upper", "$.lower"),
    "nestedArray": ("$.wrapped", "$.fiveList"),
    "nestedScalar": ("$.wrapped", "$.five"),
    "zeroInZeros": ("$.zeros", "$.zero"),
    "zeroInNulls": ("$.nulls", "$.zero"),
}

_PAYLOAD = {
    "nulls": [None], "nothing": None,
    "blanks": [""], "blank": "",
    "holders": [[]], "noItems": [],
    "boxes": [{}], "noKeys": {},
    "pairs": [[1, 2]], "pair": [1, 2], "flipped": [2, 1],
    "records": [{"a": 1, "b": "ß"}], "shuffled": {"b": "ß", "a": 1},
    "copy": {"a": 1, "b": "ß"},
    "plain": [{"x": 1, "y": 2}], "plainShuffled": {"y": 2, "x": 1},
    "upper": ["Ä"], "upperLetter": "Ä", "lower": "ä",
    "wrapped": [[5]], "fiveList": [5], "five": 5,
    "zeros": [0], "zero": 0,
}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayContains at its edges: null, "", [] and {} are found as one-element members; an
    object matches only with its keys in the same order, and array order, letter case, nesting
    and 0 against null all decide membership, each beside an exact match of the same shape.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    holders: list = []
    params = {f"{key}.$": f"States.ArrayContains({arr}, {val})"
              for key, (arr, val) in _PROBES.items()}
    definition = {"StartAt": "Look", "States": {
        "Look": {"Type": "Pass", "Parameters": params, "End": True}}}
    machine_arn = _machine(ctx, sfn, ctx.unique_name("sim2real-sfn-ac-"), definition,
                           _assumable_role(ctx, holders), holders)

    desc = _finish(ctx, sfn, machine_arn, ctx.unique_name("run-"), _PAYLOAD)
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    want = {
        "nullInNulls": True,
        "blankInBlanks": True,
        "emptyArrayInArrays": True,
        "emptyObjectInObjects": True,
        "sameArray": True,
        "reorderedArray": False,
        "sameKeyOrder": True,
        "reorderedKeys": False,
        "reorderedPlainKeys": False,
        "sameCase": True,
        "otherCase": False,
        "nestedArray": True,
        "nestedScalar": False,
        "zeroInZeros": True,
        "zeroInNulls": False,
    }
    assert got == want, f"ArrayContains edges\nexpected: {want!r}\ngot     : {got!r}"
    assert all(type(v) is bool for v in got.values()), (
        f"every answer must be a JSON boolean, got {got!r}"
    )

    exits = [json.loads(e["stateExitedEventDetails"]["output"])
             for e in _history(sfn, desc["executionArn"]) if e["type"] == "PassStateExited"]
    assert exits == [want], f"the Look state's recorded exit was {exits!r}"

    _retire_machine(ctx, sfn, machine_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
