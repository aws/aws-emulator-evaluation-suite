"""state-machine-target-without-input-receives-the-default-scheduled-event."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "state-machine-target-without-input-receives-the-default-scheduled-event"
GROUP = "default-payload"
SERVICES = ["scheduler", "stepfunctions"]

_ROLE_NOT_ASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
_LEAD_S = 20
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TAG = [{"Key": "sim2real", "Value": "sfn-default-event"}]


def _budget(ctx, cap_s: float) -> float:
    """A wait's cap, held under the runner's remaining time."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, principal: str, statements: list) -> str:
    """An IAM role trusting ``principal`` with an inline policy of ``statements``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sfndef-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]

    def drop() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="target-access",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
    return arn


def _make_machine(ctx, role_arn: str) -> str:
    """A STANDARD state machine of one Pass state, retried while its new role propagates."""
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-xsvc-sfndef-")
    definition = {"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "End": True}}}
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, type="STANDARD", roleArn=role_arn,
                definition=json.dumps(definition), tags=[{"key": "sim2real", "value": "1"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return arn


def _due() -> tuple[datetime.datetime, str]:
    """A one-time instant a short lead ahead, and its at() expression."""
    when = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    when += datetime.timedelta(seconds=_LEAD_S)
    return when, f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


def _schedule_accepted(ctx, name: str, target: dict) -> tuple[str, datetime.datetime]:
    """Create an ENABLED one-time schedule, retrying only the role-propagation refusal.

    Returns its ARN and the instant it is due at."""
    sch = ctx.client("scheduler")
    delay = 1.0
    for attempt in range(10):
        when, expression = _due()
        try:
            arn = sch.create_schedule(
                Name=name, ScheduleExpression=expression, ScheduleExpressionTimezone="UTC",
                FlexibleTimeWindow={"Mode": "OFF"}, State="ENABLED", Target=target,
            )["ScheduleArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _ROLE_NOT_ASSUMABLE or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    return arn, when


def _executions(sfn, machine_arn: str) -> list:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
    return [e for page in pages for e in page["executions"]]


_ENVELOPE_KEYS = {"version", "id", "detail-type", "source", "account", "time", "region",
                  "resources", "detail"}


# timing:real-time — schedule: 20 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A templated Step Functions target given no Input starts an execution whose input is the
    default Scheduled Event envelope naming this schedule, account, Region and due instant.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_Target.html
    """
    sfn = ctx.client("stepfunctions")

    machine_role = _make_role(ctx, "states.amazonaws.com", [])
    machine_arn = _make_machine(ctx, machine_role)
    starter = _make_role(ctx, "scheduler.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn}
    ])

    name = ctx.unique_name("sim2real-xsvc-sfndef-")
    schedule_arn, due = _schedule_accepted(ctx, name, {"Arn": machine_arn, "RoleArn": starter})

    deadline = time.monotonic() + _budget(ctx, 150)
    runs = _executions(sfn, machine_arn)
    while not runs:
        if time.monotonic() > deadline:
            raise AssertionError("the schedule without Input started no execution in time")
        time.sleep(2)
        runs = _executions(sfn, machine_arn)
    assert len(runs) == 1, f"expected one execution of the state machine, found {len(runs)}"

    detail = sfn.describe_execution(executionArn=runs[0]["executionArn"])
    deadline = time.monotonic() + _budget(ctx, 60)
    while detail["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("the execution did not finish in time")
        time.sleep(1)
        detail = sfn.describe_execution(executionArn=runs[0]["executionArn"])
    assert detail["status"] == "SUCCEEDED", f"execution ended {detail['status']!r}"

    event = json.loads(detail["input"])
    assert set(event) == _ENVELOPE_KEYS, (
        f"the default input carries keys {sorted(event)!r}, expected {sorted(_ENVELOPE_KEYS)!r}"
    )
    fixed = {k: event[k] for k in ("version", "detail-type", "source", "detail")}
    want = {"version": "0", "detail-type": "Scheduled Event", "source": "aws.scheduler",
            "detail": "{}"}
    assert fixed == want, f"the default input's fixed fields are {fixed!r}, expected {want!r}"
    assert event["resources"] == [schedule_arn], (
        f"resources is {event['resources']!r}, expected only this schedule's ARN"
    )
    assert (event["account"], event["region"]) == (ctx.account, ctx.region), (
        f"the default input names Region {event['region']!r} and an account other than the "
        f"schedule's own" if event["account"] != ctx.account
        else f"the default input names Region {event['region']!r}, expected {ctx.region!r}"
    )
    expected_time = due.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert event["time"] == expected_time, (
        f"the default input's time is {event['time']!r}, expected the due instant {expected_time!r}"
    )
    assert re.fullmatch(_UUID, event["id"]), (
        f"the default input's id is not a UUID: {event['id']!r}"
    )
    assert json.loads(detail["output"]) == event, (
        "the Pass state's output does not echo the default input it received"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
