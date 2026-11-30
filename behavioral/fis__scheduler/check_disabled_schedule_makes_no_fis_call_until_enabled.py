"""disabled-schedule-makes-no-fis-call-until-enabled."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-schedule-makes-no-fis-call-until-enabled"
GROUP = "state"
SERVICES = ["fis", "scheduler"]

_TAG_TEMPLATE = "arn:aws:scheduler:::aws-sdk:fis:tagResource"
_TAG_VALUE = "disabled-schedule-fis"
_LEAD_S = 45


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30))


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _role(ctx, principal: str, statements: list) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-fisoff-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name, PolicyName="inline",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
    return arn


def _template(ctx, fis, role_arn: str) -> tuple[str, str]:
    """An experiment template holding one wait action; returns (id, arn)."""
    created = None
    delay = 2.0
    for attempt in range(10):
        try:
            created = fis.create_experiment_template(
                description="sim2real wait-only template",
                roleArn=role_arn,
                stopConditions=[{"source": "none"}],
                targets={},
                actions={"hold": {"actionId": "aws:fis:wait",
                                  "parameters": {"duration": "PT1M"}}},
                tags={"sim2real": _TAG_VALUE},
            )["experimentTemplate"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    tid = created["id"]
    ctx.on_cleanup(_teardown(lambda: fis.delete_experiment_template(id=tid),
                             "ResourceNotFoundException"))
    return tid, created["arn"]


def _at() -> str:
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_LEAD_S)
    return f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


def _schedule_args(role_arn: str, template_arn: str, marker: str, state: str) -> dict:
    return {
        "ScheduleExpression": _at(),
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "State": state,
        "Target": {
            "Arn": _TAG_TEMPLATE,
            "RoleArn": role_arn,
            "Input": json.dumps({"ResourceArn": template_arn, "Tags": {"fired": marker}}),
            "RetryPolicy": {"MaximumRetryAttempts": 2, "MaximumEventAgeInSeconds": 300},
        },
    }


def _fired(fis, tid: str):
    return fis.get_experiment_template(id=tid)["experimentTemplate"].get("tags", {}).get("fired")


def _await_fired(ctx, fis, tid: str, what: str) -> str:
    deadline = time.monotonic() + _wait_s(ctx, 240.0)
    while True:
        value = _fired(fis, tid)
        if value is not None:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never tagged its experiment template")
        time.sleep(2)


# timing:real-time — schedule: 45 s https://docs.aws.amazon.com/fis/latest/userguide/experiment-scheduler.html
@tags(
    "axis:negative-delivery",
    "cap:c4",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A DISABLED schedule makes no call to its FIS target while its ENABLED twin does at the same
    instant, and the same schedule makes that call once updated to ENABLED.

    Reference: https://docs.aws.amazon.com/fis/latest/userguide/disable-delete-experiment-schedule.html
    """
    fis = ctx.client("fis")
    sch = ctx.client("scheduler")

    fis_role = _role(ctx, "fis.amazonaws.com", [])
    on_tid, on_arn = _template(ctx, fis, fis_role)
    off_tid, off_arn = _template(ctx, fis, fis_role)
    invoker = _role(ctx, "scheduler.amazonaws.com", [{
        "Effect": "Allow", "Action": "fis:TagResource", "Resource": [on_arn, off_arn],
    }])

    on_name = ctx.unique_name("sim2real-xsvc-fisoff-on-")[:64]
    off_name = ctx.unique_name("sim2real-xsvc-fisoff-off-")[:64]
    on_marker = ctx.unique_name("enabled-")
    off_marker = ctx.unique_name("resumed-")
    delay = 2.0
    for attempt in range(10):
        try:
            sch.create_schedule(Name=on_name, **_schedule_args(invoker, on_arn, on_marker, "ENABLED"))
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=on_name),
                             "ResourceNotFoundException"))
    sch.create_schedule(Name=off_name, **_schedule_args(invoker, off_arn, off_marker, "DISABLED"))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=off_name),
                             "ResourceNotFoundException"))
    nominal = time.time() + _LEAD_S

    got = _await_fired(ctx, fis, on_tid, f"the ENABLED schedule {on_name}")
    assert got == on_marker, f"the ENABLED schedule tagged fired={got!r}, expected {on_marker!r}"
    lag_s = max(0.0, time.time() - nominal)

    # Twin barrier: hold the DISABLED leg's absence over max(10 s, 3x the control's lag).
    end = time.monotonic() + max(10.0, 3.0 * lag_s)
    stray = _fired(fis, off_tid)
    while stray is None and time.monotonic() < end:
        time.sleep(2)
        stray = _fired(fis, off_tid)
    assert stray is None, f"the DISABLED schedule called FIS anyway: fired={stray!r}"
    state = sch.get_schedule(Name=off_name)["State"]
    assert state == "DISABLED", f"the held schedule reads State {state!r}, expected 'DISABLED'"

    # Resume: the same schedule, ENABLED with a fresh instant, now makes the call.
    sch.update_schedule(Name=off_name, **_schedule_args(invoker, off_arn, off_marker, "ENABLED"))
    resumed = _await_fired(ctx, fis, off_tid, f"{off_name} once ENABLED")
    assert resumed == off_marker, f"the resumed schedule tagged fired={resumed!r}, expected {off_marker!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
