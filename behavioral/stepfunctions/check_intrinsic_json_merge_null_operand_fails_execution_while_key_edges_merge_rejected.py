"""intrinsic-json-merge-null-operand-fails-execution-while-key-edges-merge-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-json-merge-null-operand-fails-execution-while-key-edges-merge-rejected"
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
    name = ctx.unique_name("sim2real-sfn-jmn-")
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.JsonMerge at its edges merges an empty-string key, case-distinct keys, a dotted key,
    falsy overrides and an object with itself, but a JSON null in place of an object fails the
    execution with States.Runtime before the state exits.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    holders: list = []
    definition = {
        "StartAt": "Merge",
        "States": {
            "Merge": {
                "Type": "Pass",
                "Parameters": {
                    "merged.$": "States.JsonMerge($.left, $.right, false)",
                    "self.$": "States.JsonMerge($.left, $.left, false)",
                },
                "Next": "Done",
            },
            "Done": {"Type": "Pass", "End": True},
        },
    }
    machine_arn = _machine(ctx, sfn, ctx.unique_name("sim2real-sfn-jmn-"), definition,
                           _assumable_role(ctx, holders), holders)

    left = {"": "blank", "Key": 1, "a.b": "dotted", "n": 9, "s": "text", "on": True, "l": [1]}
    right = {"key": 2, "n": 0, "s": "", "on": False, "l": [], "": {}}
    good = _finish(ctx, sfn, machine_arn, ctx.unique_name("run-"), {"left": left, "right": right})
    assert good["status"] == "SUCCEEDED", (
        f"the edge-key merge ended {good['status']!r}: error={good.get('error')!r} "
        f"cause={good.get('cause')!r}"
    )
    want = {"merged": {**left, **right}, "self": left}
    got = json.loads(good["output"])
    assert got == want, f"edge-key merge\nexpected: {want!r}\ngot     : {got!r}"

    bad = _finish(ctx, sfn, machine_arn, ctx.unique_name("run-"), {"left": left, "right": None})
    assert bad["status"] == "FAILED", (
        f"JsonMerge with a null second operand ended {bad['status']!r}, "
        f"output={bad.get('output')!r}"
    )
    assert bad.get("error") == "States.Runtime", (
        f"JsonMerge with a null operand failed with error={bad.get('error')!r} "
        f"cause={bad.get('cause')!r}, expected 'States.Runtime'"
    )
    # The cause is service-worded free text: only its presence is graded.
    cause = bad.get("cause")
    assert isinstance(cause, str) and cause.strip(), (
        f"the failed run carries no failure cause: {cause!r}"
    )
    assert bad.get("output") is None, f"the failed run still produced output {bad.get('output')!r}"
    events = _history(sfn, bad["executionArn"])
    entered = [e["stateEnteredEventDetails"]["name"] for e in events
               if e["type"].endswith("StateEntered")]
    exited = [e["stateExitedEventDetails"]["name"] for e in events
              if e["type"].endswith("StateExited")]
    assert entered == ["Merge"] and exited == [], (
        f"the failed run entered {entered!r} and exited {exited!r}; expected Merge entered only"
    )

    again = _finish(ctx, sfn, machine_arn, ctx.unique_name("run-"), {"left": left, "right": {}})
    assert again["status"] == "SUCCEEDED" and json.loads(again["output"]) == {
        "merged": left, "self": left}, (
        f"the same machine with an empty object in place of null ended {again['status']!r} "
        f"with output {again.get('output')!r}"
    )

    _retire_machine(ctx, sfn, machine_arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
