"""update-schedule-input-limit-counts-utf8-bytes-not-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-input-limit-counts-utf8-bytes-not-characters-rejected"
GROUP = "input-size"
SERVICES = ["scheduler", "sqs"]

_LIMIT_BYTES = 262144
_TWO_BYTE = "é"  # encodes to two bytes in UTF-8
_LABEL = {"Key": "sim2real", "Value": CHECK}
_WHEN = "at(2038-03-15T08:30:00)"


def _teardown(undo, *not_found):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn):
    """``(code, message)`` from the ClientError ``fn`` raises; success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request should have been refused; it returned {result!r}")


def _queue_role(ctx, iam, queue_arn):
    """A role this account's schedules can assume, scoped to sending to one queue."""
    name = ctx.unique_name("sim2real-inbytes-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_LABEL]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="queue-send", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-send"), "NoSuchEntity"))
    return arn


def _create_after_role_settles(ctx, sch, name, target):
    """CreateSchedule; the new role's IAM-propagation refusal is the only one retried."""
    wait = 2.0
    for attempt in range(10):
        try:
            sch.create_schedule(
                Name=name, ScheduleExpression=_WHEN, FlexibleTimeWindow={"Mode": "OFF"}, Target=target,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower() or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 10.0)
            continue
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
        return


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateSchedule bounds Target.Input at 262144 UTF-8 bytes, not characters: 131073 characters
    making 262145 bytes are refused and leave the stored Input as it was, while 131073 ASCII and
    131072 two-byte characters (262144 bytes) are kept byte-exact."""
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-inbytes-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _queue_role(ctx, iam, queue_arn)

    name = ctx.unique_name("sim2real-inbytes-")
    _create_after_role_settles(ctx, sch, name, {"Arn": queue_arn, "RoleArn": role_arn, "Input": "seed"})

    def update(text):
        return sch.update_schedule(
            Name=name, ScheduleExpression=_WHEN, FlexibleTimeWindow={"Mode": "OFF"},
            Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": text},
        )

    over_chars = _LIMIT_BYTES // 2 + 1
    ascii_text = "a" * over_chars
    update(ascii_text)
    held = sch.get_schedule(Name=name)["Target"]["Input"]
    assert held == ascii_text, (
        f"after an Input of {over_chars} ASCII characters GetSchedule holds {len(held)} characters"
    )

    wide_over = _TWO_BYTE * (_LIMIT_BYTES // 2) + "a"
    assert len(wide_over) == over_chars and len(wide_over.encode("utf-8")) == _LIMIT_BYTES + 1
    got = _rejection(lambda: update(wide_over))
    assert got == ("ValidationException", f"The input size for the target cannot exceed {_LIMIT_BYTES} bytes."), (
        f"an Input of {over_chars} characters ({_LIMIT_BYTES + 1} bytes) was answered with {got!r}"
    )
    after = sch.get_schedule(Name=name)["Target"]["Input"]
    assert after == ascii_text, (
        f"the refused update changed the stored Input to {len(after)} characters starting {after[:8]!r}"
    )

    wide_at = _TWO_BYTE * (_LIMIT_BYTES // 2)
    update(wide_at)
    stored = sch.get_schedule(Name=name)["Target"]["Input"]
    assert stored == wide_at, (
        f"an Input of exactly {_LIMIT_BYTES} bytes reads back as {len(stored)} characters, "
        f"{len(stored.encode('utf-8'))} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
