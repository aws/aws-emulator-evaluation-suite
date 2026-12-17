"""one-time-schedule-without-input-sends-the-default-event-to-its-queue."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-time-schedule-without-input-sends-the-default-event-to-its-queue"
GROUP = "target-input"
SERVICES = ["scheduler"]

_UTC = datetime.timezone.utc
_DELIVERY_CAP_S = 300.0


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _send_role(ctx, queue_arn: str) -> str:
    """A role EventBridge Scheduler may assume that can send only to ``queue_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dfltev-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="send", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


def _create_once_role_is_assumable(sched, **request):
    """CreateSchedule, retried with backoff only while the new role cannot yet be assumed."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sched.create_schedule(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _deadline(ctx, cap_s: float) -> float:
    """A monotonic deadline ``cap_s`` ahead, kept inside the time the run has left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    return time.monotonic() + budget


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A one-time schedule with no Input sends its SQS target the default Scheduled Event: source
    aws.scheduler, empty detail, the schedule's ARN as its one resource and the at() instant as time.

    Reference: https://docs.aws.amazon.com/scheduler/latest/APIReference/API_Target.html
    """
    sqs = ctx.client("sqs")
    sched = ctx.client("scheduler")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-dfltev-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _send_role(ctx, queue_arn)

    # The first whole minute at least a minute ahead, so the at() instant is still in the future.
    now = datetime.datetime.now(_UTC)
    fire_at = now.replace(second=0, microsecond=0) + datetime.timedelta(minutes=2)
    name = ctx.unique_name("sim2real-dfltev-at-")
    created = _create_once_role_is_assumable(
        sched, Name=name, ScheduleExpression=f"at({fire_at:%Y-%m-%dT%H:%M:%S})",
        ScheduleExpressionTimezone="UTC", FlexibleTimeWindow={"Mode": "OFF"},
        ActionAfterCompletion="NONE", Target={"Arn": queue_arn, "RoleArn": role_arn})
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=name),
                             "ResourceNotFoundException"))
    schedule_arn = created["ScheduleArn"]
    want_arn = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/default/{name}"
    assert schedule_arn == want_arn, f"CreateSchedule returned an ARN of length {len(schedule_arn)}"
    stored = sched.get_schedule(Name=name)["Target"]
    assert "Input" not in stored, f"GetSchedule reports an Input {stored.get('Input')!r}"

    deadline = _deadline(ctx, _DELIVERY_CAP_S)
    bodies: list[str] = []
    while not bodies:
        wait = int(max(1, min(20, deadline - time.monotonic())))
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=wait)
        bodies = [m["Body"] for m in got.get("Messages", [])]
        if not bodies and time.monotonic() >= deadline:
            raise AssertionError(
                f"no message reached the queue by the deadline; the schedule was due at "
                f"{fire_at.isoformat()}"
            )

    event = json.loads(bodies[0])
    fixed = {k: event.get(k) for k in ("version", "detail-type", "source", "detail")}
    want_fixed = {"version": "0", "detail-type": "Scheduled Event", "source": "aws.scheduler",
                  "detail": "{}"}
    assert fixed == want_fixed, f"the default event carried {fixed!r}, expected {want_fixed!r}"
    assert event.get("resources") == [schedule_arn], (
        f"the default event names {len(event.get('resources') or [])} resource(s), expected only "
        f"the schedule that fired"
    )
    where = (event.get("account"), event.get("region"))
    assert where == (ctx.account, ctx.region), (
        f"the default event names region {event.get('region')!r} and an account of length "
        f"{len(str(event.get('account')))}, expected the schedule's own"
    )
    assert str(uuid.UUID(event["id"])) == event["id"], f"event id {event['id']!r} is not a UUID"
    want_time = f"{fire_at:%Y-%m-%dT%H:%M:%SZ}"
    assert event.get("time") == want_time, (
        f"the default event's time is {event.get('time')!r}, expected the at() instant {want_time!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
