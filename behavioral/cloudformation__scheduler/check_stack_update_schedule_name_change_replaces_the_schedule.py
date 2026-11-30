"""stack-update-schedule-name-change-replaces-the-schedule."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-update-schedule-name-change-replaces-the-schedule"
GROUP = "replacement"
SERVICES = ["cloudformation", "scheduler"]

_ROLE_RETRY_ATTEMPTS = 10
_STACK_WAIT_S = 600.0
_CHANGE_SET_WAIT_S = 180.0
# Stack statuses after which nothing is still in flight; REVIEW_IN_PROGRESS is not one of them.
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {
        "ScheduleName": {"Type": "String"},
        "Note": {"Type": "String"},
        "QueueArn": {"Type": "String"},
        "RoleArn": {"Type": "String"},
    },
    "Resources": {
        "Timer": {
            "Type": "AWS::Scheduler::Schedule",
            "Properties": {
                "Name": {"Ref": "ScheduleName"},
                "Description": {"Ref": "Note"},
                # DISABLED, and its single occurrence is years away: it never fires.
                "ScheduleExpression": "at(2034-11-03T06:15:00)",
                "State": "DISABLED",
                "FlexibleTimeWindow": {"Mode": "OFF"},
                "Target": {"Arn": {"Ref": "QueueArn"}, "RoleArn": {"Ref": "RoleArn"}},
            },
        }
    },
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on ``not_found`` codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settle(cfn, stack_id: str) -> str:
    """The stack's status once it reaches a settled state; raises if it does not in time."""
    deadline = time.monotonic() + _STACK_WAIT_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_STACK_WAIT_S:.0f}s")
        time.sleep(5)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait until it is DELETE_COMPLETE, so the role outlives its schedule."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion ended {status!r}")


def _change_set(cfn, stack_id: str, name: str, params: dict) -> list:
    """Create an UPDATE change set for ``params``, wait for it, and return its resource changes."""
    cfn.create_change_set(
        StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE",
        UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
    )
    deadline = time.monotonic() + _CHANGE_SET_WAIT_S
    while True:
        desc = cfn.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set {name} still {desc['Status']!r}")
        time.sleep(3)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {name} ended {desc['Status']!r} ({desc.get('StatusReason')!r})"
    )
    return [c["ResourceChange"] for c in desc["Changes"] if c["Type"] == "Resource"]


def _sender_role(ctx, queue_arn: str) -> str:
    """A role Scheduler may assume whose only grant is SendMessage to ``queue_arn``."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cfn-rename-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="send", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send"),
                             "NoSuchEntity"))
    return arn


def _await_assumable(ctx, scheduler, queue_arn: str, role_arn: str) -> None:
    """Prove the new role is usable by Scheduler before any stack depends on it.

    A throwaway DISABLED schedule is created, retried with backoff only while IAM propagates,
    then deleted.
    """
    probe = ctx.unique_name("sim2real-cfn-rename-probe-")
    delay = 1.0
    for attempt in range(_ROLE_RETRY_ATTEMPTS):
        try:
            scheduler.create_schedule(
                Name=probe, ScheduleExpression="at(2034-11-03T06:15:00)", State="DISABLED",
                FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": queue_arn, "RoleArn": role_arn},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "ValidationException" or "assume the role" not in err["Message"]
                    or attempt == _ROLE_RETRY_ATTEMPTS - 1):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    remove_probe = _teardown(lambda: scheduler.delete_schedule(Name=probe),
                             "ResourceNotFoundException")
    ctx.on_cleanup(remove_probe)
    remove_probe()


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing Name on an AWS::Scheduler::Schedule is planned and executed as a replacement:
    the old schedule is deleted and a new one exists under the new name, while a Description
    change is an in-place update.
    """
    cfn = ctx.client("cloudformation")
    scheduler = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-cfn-rename-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    role_arn = _sender_role(ctx, queue_arn)
    _await_assumable(ctx, scheduler, queue_arn, role_arn)

    old_name = ctx.unique_name("sim2real-cfn-rename-a-")
    new_name = ctx.unique_name("sim2real-cfn-rename-b-")
    base = {"QueueArn": queue_arn, "RoleArn": role_arn, "Note": "original"}
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-cfn-rename-"), TemplateBody=_TEMPLATE,
        Parameters=[{"ParameterKey": k, "ParameterValue": v}
                    for k, v in {**base, "ScheduleName": old_name}.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    created = _settle(cfn, stack_id)
    assert created == "CREATE_COMPLETE", f"the stack create ended {created!r}"
    before = scheduler.get_schedule(Name=old_name)
    assert before["Description"] == "original", f"deployed Description {before['Description']!r}"
    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Timer"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == old_name, "the schedule's physical id is not its Name"

    # Control: a Description change is planned in place.
    in_place = _change_set(cfn, stack_id, "describe-only", {**base, "Note": "edited",
                                                            "ScheduleName": old_name})
    assert [(c["LogicalResourceId"], c["Action"], c["Replacement"]) for c in in_place] == [
        ("Timer", "Modify", "False")
    ], f"a Description-only change was planned as {in_place!r}"
    cfn.delete_change_set(StackName=stack_id, ChangeSetName="describe-only")

    renamed = _change_set(cfn, stack_id, "rename", {**base, "ScheduleName": new_name})
    assert [(c["LogicalResourceId"], c["Action"], c["Replacement"]) for c in renamed] == [
        ("Timer", "Modify", "True")
    ], f"a Name change was planned as {renamed!r}"
    name_details = [
        d for d in renamed[0]["Details"]
        if d["Target"].get("Attribute") == "Properties" and d["Target"].get("Name") == "Name"
    ]
    recreation = {d["Target"]["RequiresRecreation"] for d in name_details}
    assert name_details and recreation == {"Always"}, (
        f"the Name property change details are {name_details!r}"
    )

    cfn.execute_change_set(StackName=stack_id, ChangeSetName="rename")
    updated = _settle(cfn, stack_id)
    assert updated == "UPDATE_COMPLETE", f"the rename update ended {updated!r}"

    old = _refusal(lambda: scheduler.get_schedule(Name=old_name))
    assert old == ("ResourceNotFoundException", f"Schedule {old_name} does not exist."), (
        f"the schedule under the old name answered {old!r} after the replacement"
    )
    after = scheduler.get_schedule(Name=new_name)
    assert (after["State"], after["Description"], after["Target"]["Arn"]) == (
        "DISABLED", "original", queue_arn
    ), f"the replacement schedule reads {(after['State'], after['Description'])!r}"
    assert after["CreationDate"] > before["CreationDate"], (
        "the schedule under the new name was not created after the original one"
    )
    physical_after = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Timer"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical_after == new_name, "the stack resource does not point at the new name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
