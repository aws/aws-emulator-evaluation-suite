"""time-off-on-unscheduled-instance-rejected-like-absent-instance."""
from __future__ import annotations

import datetime
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'time-off-on-unscheduled-instance-rejected-like-absent-instance'
GROUP = 'time-off'
SERVICES = ['connectscheduling']

_GONE = "ResourceNotFoundException"
_DENIED = "AccessDeniedException"
_NOT_AUTHORIZED = "Caller is not authorized to access the requested instance."
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until three consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != _GONE:
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _await_instance_status(ctx, connect, instance_id: str) -> str:
    """DescribeInstance until the instance leaves CREATION_IN_PROGRESS."""
    deadline = time.monotonic() + _cap(ctx, 600.0)
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {status!r} when the wait ran out")
        time.sleep(2)


def _delete_instance_and_wait(ctx, connect, instance_id: str) -> None:
    """DeleteInstance, then DescribeInstance until it answers not-found."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    deadline = time.monotonic() + _cap(ctx, 240.0)
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the instance was still described when the delete wait ran out")
        time.sleep(2)


def _every(connect, operation: str, key: str, instance_id: str) -> list:
    """Every summary a paginated Connect listing of the instance returns."""
    pages = connect.get_paginator(operation).paginate(InstanceId=instance_id)
    return [item for page in pages for item in page[key]]


def _described_user(ctx, connect, instance_id: str, user_id: str) -> dict:
    """DescribeUser, retried while a just-created user is not yet readable."""
    deadline = time.monotonic() + _cap(ctx, 60.0)
    delay = 1.0
    for _ in range(8):
        try:
            return connect.describe_user(InstanceId=instance_id, UserId=user_id)["User"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("DescribeUser never found the user CreateUser returned")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ACTIVE instance without agent scheduling enabled is refused by every time off call
    with the same 403 an absent instance gets, ahead of the start/end window check, while field
    validation still answers 400 first; once the instance is deleted every answer is unchanged.
    """
    connect = ctx.client("connect")
    sched = ctx.client("connectscheduling")
    logs = ctx.client("logs")
    alias = ctx.unique_name().lower()

    # Registered first so LIFO reaps the instance's log group after the instance is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/connect/{alias}"))
    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=False,
        OutboundCallsEnabled=False,
        Tags={"check": CHECK},
    )
    instance_id = made["Id"]
    instance_arn = made["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_instance_and_wait(ctx, connect, instance_id), _GONE))
    assert _UUID.match(instance_id), f"CreateInstance returned an Id that is not a UUID ({len(instance_id)} chars)"
    arn_shape = rf"^arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{re.escape(ctx.account)}:instance/{re.escape(instance_id)}$"
    assert re.match(arn_shape, instance_arn), (
        "CreateInstance returned an Arn that is not this account's and Region's instance ARN for its Id"
    )

    status = _await_instance_status(ctx, connect, instance_id)
    assert status == "ACTIVE", f"the new instance settled at {status!r}, not ACTIVE"

    profiles = _every(connect, "list_security_profiles", "SecurityProfileSummaryList", instance_id)
    agent_profiles = [p["Id"] for p in profiles if p["Name"] == "Agent"]
    assert len(agent_profiles) == 1, (
        f"a new instance should hold one 'Agent' security profile, saw {sorted(p['Name'] for p in profiles)!r}"
    )
    routing = _every(connect, "list_routing_profiles", "RoutingProfileSummaryList", instance_id)
    assert routing, "a new instance listed no routing profile"

    username = ctx.unique_name()
    made_user = connect.create_user(
        InstanceId=instance_id,
        Username=username,
        Password=f"Aa1-{uuid.uuid4().hex}",
        IdentityInfo={"FirstName": "John", "LastName": "Doe"},
        PhoneConfig={"PhoneType": "SOFT_PHONE"},
        SecurityProfileIds=agent_profiles,
        RoutingProfileId=routing[0]["Id"],
        Tags={"check": CHECK},
    )
    user_id = made_user["UserId"]
    ctx.on_cleanup(
        _teardown(lambda: connect.delete_user(InstanceId=instance_id, UserId=user_id), _GONE)
    )
    assert _UUID.match(user_id), f"CreateUser returned a UserId that is not a UUID ({len(user_id)} chars)"
    user_arn_shape = rf"^{re.escape(instance_arn)}/agent/{re.escape(user_id)}$"
    assert re.match(user_arn_shape, made_user["UserArn"]), (
        "CreateUser returned a UserArn that is not the instance ARN followed by /agent/<UserId>"
    )

    # Positive control: the instance and the agent are live for the Connect API itself.
    described = _described_user(ctx, connect, instance_id, user_id)
    assert described["Username"] == username, (
        f"DescribeUser returned username {described['Username']!r}, expected {username!r}"
    )

    start = datetime.datetime.now(datetime.timezone.utc).replace(
        minute=0, second=0, microsecond=0
    ) + datetime.timedelta(days=21)
    end = start + datetime.timedelta(hours=8)
    activity = str(uuid.uuid4())
    absent_time_off = f"to-{uuid.uuid4().hex[:20]}"

    def create(instance, start_at, end_at, approval="AWAIT_APPROVAL"):
        return lambda: sched.create_time_off(
            InstanceId=instance, UserId=user_id, ShiftActivityId=activity,
            StartAt=start_at, EndAt=end_at, ApprovalType=approval,
        )

    refused = {
        "CreateTimeOff": create(instance_id, start, end),
        "CreateTimeOff by ARN": create(instance_arn, start, end),
        "CreateTimeOff ending before it starts": create(instance_id, end, start),
        "PutTimeOffBalance": lambda: sched.put_time_off_balance(
            InstanceId=instance_id, UserId=user_id, ShiftActivityId=activity,
            Balance={"Value": 480, "Unit": "MINUTES"},
        ),
        "GetTimeOff": lambda: sched.get_time_off(
            InstanceId=instance_id, UserId=user_id, TimeOffId=absent_time_off
        ),
        "ApproveTimeOff": lambda: sched.approve_time_off(
            InstanceId=instance_id, UserId=user_id, TimeOffId=absent_time_off
        ),
        "RejectTimeOff": lambda: sched.reject_time_off(
            InstanceId=instance_id, UserId=user_id, TimeOffId=absent_time_off
        ),
        "CancelTimeOff": lambda: sched.cancel_time_off(
            InstanceId=instance_id, UserId=user_id, TimeOffId=absent_time_off
        ),
    }
    expected = "ApprovalType must satisfy enum value set: [AUTOMATIC, AWAIT_APPROVAL]."

    def assert_answers(state: str) -> None:
        for label, call in refused.items():
            code, message = _refusal(call)
            assert (code, message) == (_DENIED, _NOT_AUTHORIZED), (
                f"{label} on the {state} instance answered {code!r} {message!r}, "
                f"expected {_DENIED!r} {_NOT_AUTHORIZED!r}"
            )
        # The legal neighbour of the refused CreateTimeOff: one enum value off is caught first.
        code, message = _refusal(create(instance_id, start, end, approval="ON_DEMAND"))
        assert (code, message) == ("ValidationException", expected), (
            f"an ApprovalType outside its enum on the {state} instance answered "
            f"{code!r} {message!r}, expected 'ValidationException' {expected!r}"
        )

    assert_answers("live unscheduled")
    _delete_instance_and_wait(ctx, connect, instance_id)
    assert_answers("deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
