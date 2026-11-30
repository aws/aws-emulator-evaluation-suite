"""list-schedules-name-prefix-longer-than-64-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schedules-name-prefix-longer-than-64-characters-rejected"
GROUP = "list-filters"
SERVICES = ["iam", "scheduler", "sqs"]

_TRUST_PENDING = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; raises when ``fn`` succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a successful answer {answer!r}")


def _listed(scheduler, prefix: str) -> list[str]:
    """Every schedule name ListSchedules returns for ``prefix``, across pages."""
    found: list[str] = []
    kwargs = {"NamePrefix": prefix}
    while True:
        page = scheduler.list_schedules(**kwargs)
        found.extend(s["Name"] for s in page["Schedules"])
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSchedules filters by a NamePrefix of up to 64 characters, matching a schedule whose
    whole name is that prefix, and refuses a 65-character prefix with its length constraint."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-npfx-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-npfx-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="queue-send",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="queue-send"), "NoSuchEntity"
    ))

    base = ctx.unique_name("sim2real-npfx-")
    assert len(base) < 64, f"generated base name is {len(base)} characters, too long to pad"
    full = base + "p" * (64 - len(base))
    request = {
        "Name": full,
        "State": "DISABLED",
        "ScheduleExpression": "cron(0 4 1 1 ? 2099)",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn},
    }
    # A new role's trust becomes visible to the service after a short delay.
    for attempt in range(10):
        try:
            scheduler.create_schedule(**request)
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != _TRUST_PENDING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=full), "ResourceNotFoundException"
    ))

    # The listing may trail the create; poll until the schedule is listed.
    for _ in range(10):
        at_limit = _listed(scheduler, full)
        if full in at_limit:
            break
        time.sleep(2)
    assert at_limit == [full], (
        f"a 64-character NamePrefix equal to the whole name listed {at_limit!r}, "
        "expected exactly that one schedule"
    )

    too_long = full + "p"
    code, message = _refused(lambda: scheduler.list_schedules(NamePrefix=too_long))
    assert code == "ValidationException", f"a 65-character NamePrefix was refused with {code!r}"
    assert message == (
        f"1 validation error detected: Value '{too_long}' at 'namePrefix' failed to satisfy "
        f"constraint: Member must have length less than or equal to 64"
    ), f"unexpected message for a 65-character NamePrefix: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
