"""payload-template-raw-text-orders-members-in-selector-and-parameters."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "payload-template-raw-text-orders-members-in-selector-and-parameters"
GROUP = "map_state"
SERVICES = ["stepfunctions"]

# A deleted state machine reads DELETING for a while; cleanup waits at most this long so the
# role delete after it still fits the cleanup chain's budget.
_CLEANUP_WAIT_S = 40.0
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
# One literal member, two path members: the template every surface below renders.
_PAIR = {"count": 2, "firstItem.$": "$[0].itemName", "secondItem.$": "$[1].itemName"}
# Literals and paths interleaved, three path members among them.
_WIDE = {
    "zeta.$": "$[0].itemName",
    "count": 2,
    "alpha.$": "$[1].itemName",
    "label": "fruit",
    "middle.$": "$[0].itemName",
}
_APPLES = [{"itemName": "Apple"}, {"itemName": "Apple"}]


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


def _role(ctx, iam, sfn, made: list) -> str:
    name = ctx.unique_name("sim2real-sfn-tmpl-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(_once_retired(sfn, made, lambda: iam.delete_role(RoleName=name)),
                             "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    return arn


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


def _machine(ctx, sfn, role_arn: str, definition: dict, made: list) -> str:
    name = ctx.unique_name("sim2real-sfn-tmpl-")
    arn = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is refused until IAM propagates it; no API reports that moment.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(2)
    made.append(arn)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn
    ), f"CreateStateMachine returned an ARN of unexpected shape: {arn!r}"
    return arn


def _start(sfn, machine_arn: str, payload) -> str:
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))[
        "executionArn"
    ]
    assert re.fullmatch(r"arn:aws[a-z-]*:states:[^:]+:\d{12}:execution:[^:]+:[^:]+", exec_arn), (
        f"StartExecution returned an execution ARN of unexpected shape: {exec_arn!r}"
    )
    return exec_arn


def _finish(ctx, sfn, exec_arn: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (240.0 if left is None else left) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} at its deadline")
        time.sleep(1)


def _map_machine(selector_field: str, template: dict, **map_fields) -> dict:
    return {
        "StartAt": "Fruit",
        "States": {
            "Fruit": {
                "Type": "Map",
                **map_fields,
                selector_field: template,
                "Iterator": {
                    "StartAt": "Pick",
                    "States": {"Pick": {"Type": "Pass", "Result": {"itemName": "Apple"},
                                        "End": True}},
                },
                "End": True,
            }
        },
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A payload template renders its literal members before its path members, the same way in a
    Map ResultSelector, a Map ItemSelector and Task Parameters handed to an activity worker.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-inputpath-params.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itemselector.html
    """
    sfn = ctx.client("stepfunctions")
    poller = ctx.client("stepfunctions", config=Config(read_timeout=75))
    iam = ctx.client("iam")
    made: list = []
    role_arn = _role(ctx, iam, sfn, made)
    ctx.on_cleanup(lambda: _retire(sfn, made, _CLEANUP_WAIT_S))

    raw = {}

    # ResultSelector over the Map's array of iteration results.
    rs_arn = _machine(ctx, sfn, role_arn, _map_machine(
        "ResultSelector", _PAIR, InputPath="$.input", ItemsPath="$.items"), made)
    rs = _finish(ctx, sfn, _start(sfn, rs_arn, {"input": {"items": ["A", "A"]}}))
    assert rs["status"] == "SUCCEEDED", f"ResultSelector run ended {rs['status']!r}: {rs!r}"
    raw["ResultSelector"] = rs["output"]

    wide_arn = _machine(ctx, sfn, role_arn, _map_machine(
        "ResultSelector", _WIDE, InputPath="$.input", ItemsPath="$.items"), made)
    wide = _finish(ctx, sfn, _start(sfn, wide_arn, {"input": {"items": ["A", "A"]}}))
    assert wide["status"] == "SUCCEEDED", f"wide ResultSelector run ended {wide['status']!r}"
    raw["ResultSelector-wide"] = wide["output"]

    # ItemSelector renders once per item against the Map's effective input, here the array itself.
    item = {
        "StartAt": "Fruit",
        "States": {
            "Fruit": {
                "Type": "Map",
                "ItemsPath": "$",
                "ItemSelector": _PAIR,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Keep",
                    "States": {"Keep": {"Type": "Pass", "End": True}},
                },
                "End": True,
            }
        },
    }
    is_arn = _machine(ctx, sfn, role_arn, item, made)
    sel = _finish(ctx, sfn, _start(sfn, is_arn, _APPLES))
    assert sel["status"] == "SUCCEEDED", f"ItemSelector run ended {sel['status']!r}: {sel!r}"
    raw["ItemSelector"] = sel["output"]

    # Task Parameters: the activity worker receives the rendered text as its task input.
    activity_arn = sfn.create_activity(
        name=ctx.unique_name("sim2real-sfn-tmpl-act-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["activityArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_activity(activityArn=activity_arn),
                             "ActivityDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:activity:sim2real-sfn-tmpl-act-.+",
        activity_arn,
    ), f"CreateActivity returned an ARN of unexpected shape: {activity_arn!r}"
    task = {
        "StartAt": "Work",
        "States": {"Work": {"Type": "Task", "Resource": activity_arn, "Parameters": _PAIR,
                            "TimeoutSeconds": 120, "End": True}},
    }
    task_arn = _machine(ctx, sfn, role_arn, task, made)
    task_exec = _start(sfn, task_arn, _APPLES)
    claimed = {}
    for _ in range(3):
        claimed = poller.get_activity_task(activityArn=activity_arn, workerName="fruit-worker")
        if claimed.get("taskToken"):
            break
    assert claimed.get("taskToken"), f"the worker was handed no task in three long polls: {claimed!r}"
    raw["Parameters"] = claimed["input"]
    sfn.send_task_success(taskToken=claimed["taskToken"], output=claimed["input"])
    done = _finish(ctx, sfn, task_exec)
    assert done["status"] == "SUCCEEDED", f"activity run ended {done['status']!r}: {done!r}"
    assert done["output"] == claimed["input"], (
        f"the execution output {done['output']!r} is not the worker's answer {claimed['input']!r}"
    )

    pair = '{"count":2,"secondItem":"Apple","firstItem":"Apple"}'
    expected = {
        "ResultSelector": pair,
        "ResultSelector-wide": (
            '{"count":2,"label":"fruit","zeta":"Apple","middle":"Apple","alpha":"Apple"}'
        ),
        "ItemSelector": f"[{pair},{pair}]",
        "Parameters": pair,
    }
    assert raw == expected, f"raw rendered text per surface was {raw!r}, expected {expected!r}"

    sfn.delete_activity(activityArn=activity_arn)
    left = ctx.time_left()
    _retire(sfn, made, max(60.0, (240.0 if left is None else left) - 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
