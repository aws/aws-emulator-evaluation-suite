"""activity-tasks-of-inline-map-items-each-delivered-to-one-poll."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "activity-tasks-of-inline-map-items-each-delivered-to-one-poll"
GROUP = "activity"
SERVICES = ["stepfunctions"]

_ITEMS = [{"sku": "red"}, {"sku": "green"}, {"sku": "blue"}]
_WORKER = "ledger-worker"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 30.0))
    return time.monotonic() + cap


def _create_machine(sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role's trust is not yet visible to the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Each activity task an inline Map schedules reaches exactly one GetActivityTask: one token
    per item, every item's input once, then an empty poll; the Map collects results in item order.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/sfn-best-practices.html
    """
    sfn = ctx.client("stepfunctions")
    # GetActivityTask holds the connection open for up to 60 seconds.
    poller = ctx.client("stepfunctions", config=Config(read_timeout=90, retries={"max_attempts": 2}))
    iam = ctx.client("iam")

    activity_name = ctx.unique_name("sim2real-ledger-act-")
    activity_arn = sfn.create_activity(
        name=activity_name, tags=[{"key": "sim2real", "value": CHECK}])["activityArn"]
    ctx.on_cleanup(_teardown(lambda a=activity_arn: sfn.delete_activity(activityArn=a),
                             "ActivityDoesNotExist"))
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    assert re.fullmatch(
        rf"arn:{partition}:states:{re.escape(ctx.region)}:{ctx.account}:activity:"
        rf"{re.escape(activity_name)}", activity_arn,
    ), f"activityArn has an unexpected form: {activity_arn!r}"

    role = ctx.unique_name("sim2real-ledger-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    definition = json.dumps({
        "StartAt": "Each",
        "States": {
            "Each": {
                "Type": "Map",
                "ItemsPath": "$.items",
                "MaxConcurrency": 0,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Work",
                    "States": {"Work": {"Type": "Task", "Resource": activity_arn,
                                        "TimeoutSeconds": 300, "End": True}},
                },
                "End": True,
            }
        },
    })
    machine_arn = _create_machine(sfn, ctx.unique_name("sim2real-ledger-sm-"), definition, role_arn)
    ctx.on_cleanup(_teardown(lambda a=machine_arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))

    execution_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps({"items": _ITEMS}))["executionArn"]
    assert re.fullmatch(
        re.escape(machine_arn.replace(":stateMachine:", ":execution:")) + r":[0-9a-f-]{36}",
        execution_arn,
    ), f"executionArn has an unexpected form: {execution_arn!r}"
    ctx.on_cleanup(_teardown(lambda a=execution_arn: sfn.stop_execution(executionArn=a),
                             "ExecutionDoesNotExist"))

    delivered: dict[str, dict] = {}
    for _ in _ITEMS:
        task = poller.get_activity_task(activityArn=activity_arn, workerName=_WORKER)
        token = task.get("taskToken")
        assert token and len(token) <= 2048, (
            f"a poll with {len(_ITEMS) - len(delivered)} task(s) outstanding returned no token"
        )
        assert token not in delivered, "the same task token was delivered to two polls"
        delivered[token] = json.loads(task["input"])
    inputs = sorted(json.dumps(i, sort_keys=True) for i in delivered.values())
    expected = sorted(json.dumps(i, sort_keys=True) for i in _ITEMS)
    assert inputs == expected, f"polls delivered inputs {inputs!r}, expected each item once {expected!r}"

    extra = poller.get_activity_task(activityArn=activity_arn, workerName=_WORKER)
    assert not extra.get("taskToken"), (
        "a poll after every task was handed out returned another token "
        f"with input {extra.get('input')!r}"
    )

    for token, item in delivered.items():
        sfn.send_task_success(taskToken=token, output=json.dumps({"done": item["sku"]}))

    until = _deadline(ctx, 120.0)
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            break
        if time.monotonic() > until:
            raise AssertionError("the execution was still RUNNING after every task succeeded")
        time.sleep(1)
    assert described["status"] == "SUCCEEDED", f"execution ended {described['status']!r}"
    output = json.loads(described["output"])
    assert output == [{"done": i["sku"]} for i in _ITEMS], (
        f"Map output {output!r} is not each item's result in item order"
    )

    events = [
        e
        for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn)
        for e in page["events"]
    ]
    kinds = [e["type"] for e in events]
    counts = {k: kinds.count(k) for k in ("ActivityScheduled", "ActivityStarted", "ActivitySucceeded")}
    assert counts == {k: len(_ITEMS) for k in counts}, (
        f"history activity event counts {counts!r}, expected {len(_ITEMS)} of each"
    )
    workers = {e["activityStartedEventDetails"].get("workerName")
               for e in events if e["type"] == "ActivityStarted"}
    assert workers == {_WORKER}, f"ActivityStarted events name workers {workers!r}, expected {_WORKER!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
