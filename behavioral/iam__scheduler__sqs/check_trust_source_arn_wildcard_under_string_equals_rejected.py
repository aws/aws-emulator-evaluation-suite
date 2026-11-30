"""trust-source-arn-wildcard-under-string-equals-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-source-arn-wildcard-under-string-equals-rejected"
GROUP = "trust-conditions"
SERVICES = ["iam", "scheduler", "sqs"]

_UNASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
# Seconds between a schedule's creation and its one-time at() instant.
_LEAD_S = 40
# Bounds on waits for IAM to make a fresh trust policy usable, and for a delivery to land.
_PROPAGATION_S = 180
_DELIVERY_S = 360


def _expect_refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _until(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else min(cap_s, max(left - 10, 0)))


def _gone(undo, *codes: str):
    """A cleanup that runs ``undo`` and treats only ``codes`` as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _trust(account: str, operator: str, source_arn: str) -> str:
    """A Scheduler trust policy matching ``source_arn`` under ``operator``, pinned to ``account``."""
    condition: dict = {"StringEquals": {"aws:SourceAccount": account}}
    condition.setdefault(operator, {})["aws:SourceArn"] = source_arn
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "scheduler.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": condition,
                }
            ],
        }
    )


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _make_role(ctx, iam, trust: str, queue_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-trust-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="send-to-own-queue",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}
                ],
            }
        ),
    )
    return name, arn


def _at_soon() -> str:
    instant = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_LEAD_S)
    return f"at({instant.strftime('%Y-%m-%dT%H:%M:%S')})"


def _schedule_kwargs(group: str, name: str, queue_arn: str, role_arn: str, marker: str) -> dict:
    return {
        "Name": name,
        "GroupName": group,
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {
            "Arn": queue_arn,
            "RoleArn": role_arn,
            "Input": json.dumps({"marker": marker}),
            "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 600},
        },
    }


def _create_once_usable(ctx, sch, kwargs: dict) -> None:
    """CreateSchedule, waiting out IAM propagation of the role's trust policy within a bound."""
    deadline = _until(ctx, _PROPAGATION_S)
    attempt = 0
    while True:
        attempt += 1
        try:
            sch.create_schedule(ScheduleExpression=_at_soon(), **kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt >= 10:
                raise
            if time.monotonic() >= deadline:
                raise
        time.sleep(min(2 ** attempt, 20))


def _collect(ctx, sqs, url: str, wanted: set[str]) -> dict[str, dict]:
    """Receive from ``url`` until every marker in ``wanted`` has arrived; returns all by marker."""
    seen: dict[str, dict] = {}
    deadline = _until(ctx, _DELIVERY_S)
    while not wanted <= set(seen):
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"markers {sorted(wanted - set(seen))!r} never reached the queue; "
                f"arrived: {sorted(seen)!r}"
            )
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10
        ).get("Messages", []):
            seen[json.loads(msg["Body"])["marker"]] = msg
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


# timing:real-time — schedule: 40 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection",
    "cap:c7",
    "cap:c4",
    "concern:negative-classes",
    "concern:eventing",
    "concern:e2e",
    "dp:api",
    "plane:control",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A wildcard aws:SourceArn matches only under ArnLike: Scheduler cannot assume a role whose
    trust puts it under StringEquals, while ArnLike and an exact StringEquals value both deliver.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/cross-service-confused-deputy-prevention.html
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-trust-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    stem = ctx.unique_name("sim2real-xsvc-trust-g-")
    group = f"{stem}-a"
    group_arn = sch.create_schedule_group(
        Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ScheduleGroupArn"]
    ctx.on_cleanup(
        _gone(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException")
    )
    expected_group_arn = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule-group/{group}"
    assert group_arn == expected_group_arn, (
        f"schedule group ARN is {group_arn!r}, expected {expected_group_arn!r}"
    )
    pattern = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule-group/{stem}-*"

    # The literal-wildcard role is created first, so it is the oldest when it is refused.
    eq_name, eq_role = _make_role(
        ctx, iam, _trust(ctx.account, "StringEquals", pattern), queue_arn
    )
    _, like_role = _make_role(ctx, iam, _trust(ctx.account, "ArnLike", pattern), queue_arn)
    _, exact_role = _make_role(
        ctx, iam, _trust(ctx.account, "StringEquals", group_arn), queue_arn
    )

    def _schedule(role: str, marker: str) -> tuple[str, dict]:
        name = ctx.unique_name("sim2real-xsvc-trust-s-")
        ctx.on_cleanup(
            _gone(
                lambda n=name: sch.delete_schedule(Name=n, GroupName=group),
                "ResourceNotFoundException",
            )
        )
        return name, _schedule_kwargs(group, name, queue_arn, role, marker)

    like_marker = ctx.unique_name("arnlike-")
    exact_marker = ctx.unique_name("exact-")
    eq_marker = ctx.unique_name("literal-")
    _, like_kwargs = _schedule(like_role, like_marker)
    _create_once_usable(ctx, sch, like_kwargs)
    _, exact_kwargs = _schedule(exact_role, exact_marker)
    _create_once_usable(ctx, sch, exact_kwargs)

    # The two controls are usable, so the older literal-wildcard role has propagated too.
    eq_schedule, eq_kwargs = _schedule(eq_role, eq_marker)
    got = _expect_refusal(lambda: sch.create_schedule(ScheduleExpression=_at_soon(), **eq_kwargs))
    assert got == ("ValidationException", _UNASSUMABLE), (
        f"a role trusting a wildcard aws:SourceArn under StringEquals gave {got!r}, expected "
        f"ValidationException {_UNASSUMABLE!r}"
    )
    missing = _expect_refusal(lambda: sch.get_schedule(Name=eq_schedule, GroupName=group))
    assert missing == (
        "ResourceNotFoundException",
        f"Schedule {eq_schedule} does not exist.",
    ), f"the refused schedule reads back as {missing!r}, expected it not to exist"

    delivered = _collect(ctx, sqs, queue_url, {like_marker, exact_marker})
    assert eq_marker not in delivered, (
        f"the refused schedule's payload reached the queue: arrived {sorted(delivered)!r}"
    )

    # Minutes after both controls delivered, the literal-wildcard trust still refuses.
    again = _expect_refusal(
        lambda: sch.create_schedule(ScheduleExpression=_at_soon(), **eq_kwargs)
    )
    assert again == ("ValidationException", _UNASSUMABLE), (
        f"the StringEquals wildcard trust later gave {again!r}, expected the same refusal"
    )

    # Repair the one broken thing: the same value under ArnLike.
    iam.update_assume_role_policy(
        RoleName=eq_name, PolicyDocument=_trust(ctx.account, "ArnLike", pattern)
    )
    _create_once_usable(ctx, sch, eq_kwargs)
    stored = sch.get_schedule(Name=eq_schedule, GroupName=group)
    assert stored["Target"]["RoleArn"] == eq_role, (
        f"the repaired schedule stores role {stored['Target']['RoleArn']!r}, expected {eq_role!r}"
    )
    late = _collect(ctx, sqs, queue_url, {eq_marker})
    assert json.loads(late[eq_marker]["Body"]) == {"marker": eq_marker}, (
        f"the repaired schedule delivered {late[eq_marker]['Body']!r}, expected its own Input"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
