"""untag-resource-schedule-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-schedule-arn-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_MARK = [{"Key": "sim2real", "Value": "untag-arn-shape"}]
# The pattern the service quotes when an ARN is not a schedule group's.
_GROUP_ARN_RULE = r"arn:aws[a-z-]*:scheduler:[a-z0-9\-]+:\d{12}:schedule-group\/[0-9a-zA-Z-_.]+"


def _teardown(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal_of(fn):
    """``(code, message)`` ``fn`` is refused with; a call that succeeds fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {reply!r}")


def _tags_of(sch, arn):
    return {t["Key"]: t["Value"] for t in sch.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource takes only a schedule-group ARN: given a schedule's ARN it is refused and the
    group keeps every tag, while the group's own ARN removes exactly the named key."""
    sch, sqs, iam = ctx.client("scheduler"), ctx.client("sqs"), ctx.client("iam")

    group = ctx.unique_name("sim2real-uta-grp-")
    group_arn = sch.create_schedule_group(
        Name=group, Tags=_MARK + [{"Key": "tier", "Value": "gold"}, {"Key": "owner", "Value": "ops"}],
    )["ScheduleGroupArn"]
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"))

    q_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-uta-q-"),
                             tags={m["Key"]: m["Value"] for m in _MARK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=q_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-uta-role-")
    role_arn = iam.create_role(RoleName=role, Tags=_MARK, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                "Principal": {"Service": "scheduler.amazonaws.com"}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": q_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send"),
                             "NoSuchEntity"))

    schedule = ctx.unique_name("sim2real-uta-s-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=schedule, GroupName=group),
                             "ResourceNotFoundException"))
    for attempt in range(10):
        # A just-created role is refused until IAM has propagated it.
        try:
            schedule_arn = sch.create_schedule(
                Name=schedule, GroupName=group, ScheduleExpression="rate(12 hours)",
                FlexibleTimeWindow={"Mode": "OFF"}, State="DISABLED",
                Target={"Arn": q_arn, "RoleArn": role_arn},
            )["ScheduleArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assume" not in err["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))

    before = _tags_of(sch, group_arn)
    assert before == {"sim2real": "untag-arn-shape", "tier": "gold", "owner": "ops"}, (
        f"the group was created with three tags but lists {before!r}"
    )

    got = _refusal_of(lambda: sch.untag_resource(ResourceArn=schedule_arn, TagKeys=["tier"]))
    want = ("ValidationException",
            f"1 validation error detected: Value '{schedule_arn}' at 'resourceArn' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {_GROUP_ARN_RULE}")
    assert got == want, (
        f"UntagResource on a schedule ARN was answered {got[0]!r} with a message "
        f"{'quoting' if _GROUP_ARN_RULE in got[1] else 'not quoting'} the schedule-group ARN pattern "
        f"({len(got[1])} characters, expected {len(want[1])}), expected {want[0]!r} and the exact message"
    )
    after_refusal = _tags_of(sch, group_arn)
    assert after_refusal == before, f"the refused untag changed the group's tags to {after_refusal!r}"

    sch.untag_resource(ResourceArn=group_arn, TagKeys=["tier"])
    after_untag = _tags_of(sch, group_arn)
    assert after_untag == {"sim2real": "untag-arn-shape", "owner": "ops"}, (
        f"untagging 'tier' through the group's ARN left {after_untag!r}"
    )
    assert sch.get_schedule(Name=schedule, GroupName=group)["State"] == "DISABLED", (
        "the schedule named by the refused untag is no longer readable as DISABLED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
