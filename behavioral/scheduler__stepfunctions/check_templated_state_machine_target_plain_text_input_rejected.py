"""templated-state-machine-target-plain-text-input-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "templated-state-machine-target-plain-text-input-rejected"
GROUP = "target-input"
SERVICES = ["scheduler", "stepfunctions"]

_PLAIN_TEXT = "hello world"
_JSON_REFUSAL = (
    "ValidationException",
    "JSON syntax error in input for the target: [Source: REDACTED "
    "(`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]",
)
_ROLE_NOT_ASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
_LEAD_S = 20
_TAG = [{"Key": "sim2real", "Value": "templated-sfn-input"}]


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
    name = ctx.unique_name("sim2real-xsvc-sfnin-")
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
    name = ctx.unique_name("sim2real-xsvc-sfnin-")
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


def _schedule_accepted(ctx, name: str, target: dict) -> str:
    """Create an ENABLED one-time schedule, retrying only the role-propagation refusal."""
    sch = ctx.client("scheduler")
    delay = 1.0
    for attempt in range(10):
        _, expression = _due()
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
    return arn


def _refused(ctx, name: str, target: dict) -> tuple[str, str]:
    """The (code, message) CreateSchedule answers; an acceptance is cleaned up, then raises."""
    sch = ctx.client("scheduler")
    _, expression = _due()
    try:
        made = sch.create_schedule(
            Name=name, ScheduleExpression=expression, ScheduleExpressionTimezone="UTC",
            FlexibleTimeWindow={"Mode": "OFF"}, State="ENABLED", Target=target,
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    raise AssertionError(f"CreateSchedule accepted plain-text Input for a state machine: {made!r}")


def _executions(sfn, machine_arn: str) -> list:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
    return [e for page in pages for e in page["executions"]]


# timing:real-time — schedule: 20 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A templated Step Functions target refuses plain-text Input and creates no schedule, while the
    same target with JSON Input is accepted and starts an execution that receives exactly that JSON.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_Target.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/using-eventbridge-scheduler.html
    """
    sch = ctx.client("scheduler")
    sfn = ctx.client("stepfunctions")

    machine_role = _make_role(ctx, "states.amazonaws.com", [])
    machine_arn = _make_machine(ctx, machine_role)
    starter = _make_role(ctx, "scheduler.amazonaws.com", [
        {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arn}
    ])

    marker = ctx.unique_name("payload-")
    accepted_name = ctx.unique_name("sim2real-xsvc-sfnin-ok-")
    _schedule_accepted(ctx, accepted_name, {
        "Arn": machine_arn, "RoleArn": starter, "Input": json.dumps({"marker": marker}),
    })

    refused_name = ctx.unique_name("sim2real-xsvc-sfnin-bad-")
    got = _refused(ctx, refused_name, {
        "Arn": machine_arn, "RoleArn": starter, "Input": _PLAIN_TEXT,
    })
    assert got == _JSON_REFUSAL, (
        f"plain-text Input for a state machine target was refused with {got!r}, "
        f"expected {_JSON_REFUSAL!r}"
    )
    try:
        leaked = sch.get_schedule(Name=refused_name)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the refused schedule exists anyway: {leaked!r}")
    expected_missing = ("ResourceNotFoundException", f"Schedule {refused_name} does not exist.")
    assert missing == expected_missing, (
        f"reading the refused schedule gave {missing!r}, expected {expected_missing!r}"
    )

    deadline = time.monotonic() + _budget(ctx, 150)
    runs = _executions(sfn, machine_arn)
    while not runs:
        if time.monotonic() > deadline:
            raise AssertionError("the schedule with JSON Input started no execution in time")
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
    delivered = json.loads(detail["input"])
    assert delivered == {"marker": marker}, (
        f"the execution received {detail['input']!r}, expected the schedule's JSON Input verbatim"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
