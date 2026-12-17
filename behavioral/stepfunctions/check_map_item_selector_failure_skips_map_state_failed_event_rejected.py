"""map-item-selector-failure-skips-map-state-failed-event-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "map-item-selector-failure-skips-map-state-failed-event-rejected"
GROUP = "map_state"
SERVICES = ["stepfunctions"]

# A deleted state machine reads DELETING for a while; cleanup waits at most this long so the
# role delete after it still fits the cleanup chain's budget.
_CLEANUP_WAIT_S = 40.0
_FINAL = frozenset({"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"})
_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _guard(fn, *absent: str):
    """Teardown wrapper: swallows only the resource's not-found codes, raises the rest."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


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


def _machine(ctx, sfn, role_arn: str, map_state: dict, made: list) -> str:
    name = ctx.unique_name("sim2real-sfn-isel-")
    definition = json.dumps({"StartAt": "Basket", "States": {"Basket": map_state}})
    arn = ""
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role IAM has not propagated yet is refused; retry a bounded number of times.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(2)
    made.append(arn)
    ctx.on_cleanup(_guard(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                          "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn
    ), f"unexpected state machine ARN shape: {arn!r}"
    return arn


def _execute(ctx, sfn, machine_arn: str) -> dict:
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn, input='["A","A"]')["executionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:execution:[^:]+:[0-9a-f-]{{36}}",
        exec_arn,
    ), f"unexpected execution ARN shape: {exec_arn!r}"
    left = ctx.time_left()
    limit = time.monotonic() + max(30.0, (240.0 if left is None else left) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _FINAL:
            return desc
        if time.monotonic() > limit:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _history(sfn, exec_arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
    return [event for page in pages for event in page["events"]]


def _basket(selector: dict, processor: dict) -> dict:
    return {
        "Type": "Map",
        "MaxConcurrency": 1,
        "ItemSelector": selector,
        "ItemProcessor": {"ProcessorConfig": {"Mode": "INLINE"}, **processor},
        "End": True,
    }


_PASS = {"StartAt": "Keep", "States": {"Keep": {"Type": "Pass", "End": True}}}
_FAIL = {"StartAt": "Drop", "States": {"Drop": {"Type": "Fail", "Error": "Fruit.Bruised",
                                                "Cause": "item rejected"}}}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Map ItemSelector naming a missing context field fails the run with States.Runtime and no
    MapIterationStarted or MapStateFailed event, while a failed iteration emits MapStateFailed.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itemselector.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-contextobject.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-sfn-isel-")
    made: list = []
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_POLICY,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(_once_retired(sfn, made, lambda: iam.delete_role(RoleName=role)),
                          "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"unexpected role ARN shape: {role_arn!r}"
    )
    ctx.on_cleanup(lambda: _retire(sfn, made, _CLEANUP_WAIT_S))

    # Legal neighbour: a selector over context fields that exist renders for every item.
    good = _execute(ctx, sfn, _machine(ctx, sfn, role_arn, _basket(
        {"index.$": "$$.Map.Item.Index", "value.$": "$$.Map.Item.Value"}, _PASS), made))
    assert good["status"] == "SUCCEEDED", f"the valid selector run ended {good['status']!r}"
    assert json.loads(good["output"]) == [{"index": 0, "value": "A"}, {"index": 1, "value": "A"}], (
        f"the valid selector rendered {good['output']!r}"
    )

    bad_arn = _machine(ctx, sfn, role_arn, _basket(
        {"index.$": "$$.Map.Item.Invalid", "value.$": "$$.Map.Item.Value"}, _PASS), made)
    bad = _execute(ctx, sfn, bad_arn)
    assert bad["status"] == "FAILED", f"the missing-field selector run ended {bad['status']!r}"
    bad_events = _history(sfn, bad["executionArn"])
    bad_types = [e["type"] for e in bad_events]
    want_bad = ["ExecutionStarted", "MapStateEntered", "MapStateStarted", "ExecutionFailed"]
    assert bad_types == want_bad, f"selector failure history was {bad_types!r}, want {want_bad!r}"
    details = bad_events[-1]["executionFailedEventDetails"]
    cause = details.get("cause", "")
    assert details.get("error") == "States.Runtime" and bad.get("error") == "States.Runtime", (
        f"expected States.Runtime, got event {details.get('error')!r} / run {bad.get('error')!r}"
    )
    assert bad.get("cause") == cause, "DescribeExecution cause differs from the ExecutionFailed event"
    head = (
        "An error occurred while executing the state 'Basket' (entered at the event id #2). "
        "The JSONPath '$$.Map.Item.Invalid' specified for the field 'index.$' could not be found "
        "in the input '"
    )
    assert cause.startswith(head) and cause.endswith("'"), (
        f"selector cause does not follow the template: {re.sub(r'[0-9]{12}', '<account>', cause)!r}"
    )
    echoed = json.loads(cause[len(head):-1])
    stamp = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z"
    run_name = bad["executionArn"].rsplit(":", 1)[1]
    machine_name = bad_arn.rsplit(":", 1)[1]
    assert re.fullmatch(stamp, echoed["Execution"].pop("StartTime", "")), "StartTime not ISO-8601"
    assert re.fullmatch(stamp, echoed["State"].pop("EnteredTime", "")), "EnteredTime not ISO-8601"
    want_echo = {
        "Execution": {"Id": bad["executionArn"], "Input": ["A", "A"], "Name": run_name,
                      "RoleArn": role_arn, "RedriveCount": 0},
        "StateMachine": {"Id": bad_arn, "Name": machine_name},
        "State": {"Name": "Basket", "RetryCount": 0},
        "Map": {"Item": {"Index": 0, "Value": "A"}},
    }
    assert echoed == want_echo, (
        "the cause echoes a context object other than the first item's: "
        f"{re.sub(r'[0-9]{12}', '<account>', json.dumps(echoed))}"
    )

    failing = _execute(ctx, sfn, _machine(ctx, sfn, role_arn, _basket(
        {"value.$": "$$.Map.Item.Value"}, _FAIL), made))
    fail_events = _history(sfn, failing["executionArn"])
    fail_types = [e["type"] for e in fail_events]
    want_fail = ["ExecutionStarted", "MapStateEntered", "MapStateStarted", "MapIterationStarted",
                 "FailStateEntered", "MapIterationFailed", "MapStateFailed", "ExecutionFailed"]
    assert fail_types == want_fail, f"iteration failure history was {fail_types!r}, want {want_fail!r}"
    assert failing["status"] == "FAILED", f"the failing iteration run ended {failing['status']!r}"
    assert fail_events[-1]["executionFailedEventDetails"] == {
        "error": "Fruit.Bruised", "cause": "item rejected"
    }, f"ExecutionFailed details were {fail_events[-1]['executionFailedEventDetails']!r}"

    left = ctx.time_left()
    _retire(sfn, made, max(60.0, (240.0 if left is None else left) - 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
