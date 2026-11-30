"""change-set-schedule-name-held-by-existing-schedule-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-schedule-name-held-by-existing-schedule-rejected"
GROUP = "validation"
SERVICES = ["cloudformation", "scheduler"]

_ROLE_RETRY_ATTEMPTS = 10
_WAIT_S = 180.0
_ONE_TIME = "at(2033-08-21T04:00:00)"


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


def _template(schedule_name: str, queue_arn: str, role_arn: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Reminder": {
                "Type": "AWS::Scheduler::Schedule",
                "Properties": {
                    "Name": schedule_name,
                    "ScheduleExpression": _ONE_TIME,
                    "State": "DISABLED",
                    "FlexibleTimeWindow": {"Mode": "OFF"},
                    "Target": {"Arn": queue_arn, "RoleArn": role_arn},
                },
            }
        },
    })


def _drop_review_stack(cfn, stack_id: str) -> None:
    """Delete a stack that only ever held a change set, waiting until it is DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + _WAIT_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"change-set stack deletion is {status!r}")
        time.sleep(3)


def _planned(ctx, cfn, label: str, body: str) -> dict:
    """Create a CREATE change set on a new stack, register its removal, return the settled view."""
    created = cfn.create_change_set(
        StackName=ctx.unique_name(f"sim2real-cs-{label}-"), ChangeSetName="plan",
        ChangeSetType="CREATE", TemplateBody=body,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    stack_id = created["StackId"]
    ctx.on_cleanup(lambda: _drop_review_stack(cfn, stack_id))
    deadline = time.monotonic() + _WAIT_S
    while True:
        desc = cfn.describe_change_set(ChangeSetName=created["Id"])
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} change set still {desc['Status']!r}")
        time.sleep(3)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change set that would create an AWS::Scheduler::Schedule under a Name an existing schedule
    holds fails name-conflict validation and cannot be executed; the held schedule is untouched.
    """
    cfn = ctx.client("cloudformation")
    scheduler = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-cs-clash-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    role = ctx.unique_name("sim2real-cs-clash-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "scheduler.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="enqueue",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="enqueue"),
                             "NoSuchEntity"))

    held = ctx.unique_name("sim2real-cs-clash-held-")
    delay = 1.0
    for attempt in range(_ROLE_RETRY_ATTEMPTS):
        try:
            scheduler.create_schedule(
                Name=held, Description="held outside any stack", ScheduleExpression=_ONE_TIME,
                State="DISABLED", FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": queue_arn, "RoleArn": role_arn},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role this new may not be assumable until IAM propagation completes.
            if (err["Code"] != "ValidationException" or "assume the role" not in err["Message"]
                    or attempt == _ROLE_RETRY_ATTEMPTS - 1):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    ctx.on_cleanup(_teardown(lambda: scheduler.delete_schedule(Name=held),
                             "ResourceNotFoundException"))
    held_before = scheduler.get_schedule(Name=held)

    # Positive control: the identical template under a free Name plans an executable Add.
    free = ctx.unique_name("sim2real-cs-clash-free-")
    control = _planned(ctx, cfn, "free", _template(free, queue_arn, role_arn))
    assert (control["Status"], control["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"the free-name change set is {(control['Status'], control['ExecutionStatus'])!r}"
    )
    assert [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"])
            for c in control["Changes"]] == [("Reminder", "Add")], (
        f"the free-name change set plans {control['Changes']!r}"
    )

    clash = _planned(ctx, cfn, "held", _template(held, queue_arn, role_arn))
    assert (clash["Status"], clash["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"the held-name change set is {(clash['Status'], clash['ExecutionStatus'])!r}"
    )
    events = cfn.describe_events(ChangeSetName=clash["ChangeSetId"])["OperationEvents"]
    failures = [
        (e["LogicalResourceId"], e["ResourceType"], e["ValidationName"],
         e["ValidationStatus"], e["ValidationFailureMode"], e["ValidationPath"])
        for e in events if e["EventType"] == "VALIDATION_ERROR"
    ]
    assert failures == [(
        "Reminder", "AWS::Scheduler::Schedule", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
        "/Resources/Reminder",
    )], f"the held-name change set's validation errors are {failures!r}"

    refused = _refusal(lambda: cfn.execute_change_set(ChangeSetName=clash["ChangeSetId"]))
    assert refused == (
        "InvalidChangeSetStatus",
        f"ChangeSet [{clash['ChangeSetId']}] cannot be executed in its current status of [FAILED]",
    ), (
        f"executing the failed change set answered {refused!r}"
    )

    held_after = scheduler.get_schedule(Name=held)
    assert (held_after["Description"], held_after["LastModificationDate"]) == (
        held_before["Description"], held_before["LastModificationDate"]
    ), "the held schedule changed after the refused change set"
    never_made = _refusal(lambda: scheduler.get_schedule(Name=free))
    assert never_made == ("ResourceNotFoundException", f"Schedule {free} does not exist."), (
        f"the unexecuted control change set left {never_made!r} for its schedule"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
