"""deploy-schedule-tags-property-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-tags-property-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]

_SETTLE_S = 420.0


def _settled(cf, stack_id, budget_s=_SETTLE_S):
    """Read the stack until its status leaves every *_IN_PROGRESS state; return that status."""
    stop = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() >= stop:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id):
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    _settled(cf, stack_id)
    cf.delete_stack(StackName=stack_id)
    end = _settled(cf, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _launch(ctx, cf, name, body):
    """CreateStack with the sim2real tag; its deletion is registered before the call returns."""
    holder = {}
    ctx.on_cleanup(lambda: holder.get("id") and _remove_stack(cf, holder["id"]))
    holder["id"] = cf.create_stack(
        StackName=name, TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    return holder["id"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"call succeeded where a refusal was expected: {got!r}")


def _operation_events(cf, stack_id):
    """Every DescribeEvents row of the stack, across all pages."""
    rows, token = [], None
    while True:
        page = cf.describe_events(StackName=stack_id, **({"NextToken": token} if token else {}))
        rows.extend(page["OperationEvents"])
        token = page.get("NextToken")
        if not token:
            return rows


def _body(schedule_name, schedule_tags=None):
    """A DISABLED schedule targeting the stack's own queue through the stack's own role."""
    schedule = {
        "Name": schedule_name,
        "ScheduleExpression": "rate(6 hours)",
        "State": "DISABLED",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": {"Fn::GetAtt": ["Inbox", "Arn"]},
                   "RoleArn": {"Fn::GetAtt": ["Invoker", "Arn"]}},
    }
    if schedule_tags is not None:
        schedule["Tags"] = schedule_tags
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Inbox": {"Type": "AWS::SQS::Queue"},
            "Invoker": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"Service": "scheduler.amazonaws.com"},
                        "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
                    }]},
                    "Policies": [{"PolicyName": "deliver", "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                                       "Resource": {"Fn::GetAtt": ["Inbox", "Arn"]}}],
                    }}],
                },
            },
            "Timer": {"Type": "AWS::Scheduler::Schedule", "Properties": schedule},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx):
    """A template giving AWS::Scheduler::Schedule a Tags property is refused and no schedule exists;
    the identical template without Tags deploys a readable schedule.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-scheduler-schedule.html
    """
    cf = ctx.client("cloudformation")
    sched = ctx.client("scheduler")
    plain_name = ctx.unique_name("sim2real-xsvc-schtag-ok")
    tagged_name = ctx.unique_name("sim2real-xsvc-schtag-bad")

    plain_stack = _launch(ctx, cf, plain_name, _body(plain_name))
    tagged_stack = _launch(ctx, cf, tagged_name,
                           _body(tagged_name, [{"Key": "team", "Value": "ops"}]))

    plain_end = _settled(cf, plain_stack)
    assert plain_end == "CREATE_COMPLETE", f"control stack ended {plain_end!r}"
    live = sched.get_schedule(Name=plain_name)
    assert (live["GroupName"], live["State"], live["ScheduleExpression"]) == (
        "default", "DISABLED", "rate(6 hours)"
    ), f"control schedule read back {live!r}"
    plain_issues = [e for e in _operation_events(cf, plain_stack)
                    if e.get("EventType") == "VALIDATION_ERROR"]
    assert plain_issues == [], f"control template drew validation errors: {plain_issues!r}"

    tagged_end = _settled(cf, tagged_stack)
    assert tagged_end == "ROLLBACK_COMPLETE", f"stack with Schedule Tags ended {tagged_end!r}"
    issues = [
        (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
         e.get("ValidationStatus"), e.get("ValidationFailureMode"), e.get("ValidationPath"))
        for e in _operation_events(cf, tagged_stack) if e.get("EventType") == "VALIDATION_ERROR"
    ]
    assert issues == [("Timer", "AWS::Scheduler::Schedule", "PROPERTY_VALIDATION", "FAILED",
                       "FAIL", "/Resources/Timer/Properties/Tags")], (
        f"validation issues of the template with Schedule Tags: {issues!r}"
    )
    built = cf.describe_stack_resources(StackName=tagged_stack)["StackResources"]
    assert built == [], f"rejected stack still lists resources: {built!r}"
    missing = _refusal(lambda: sched.get_schedule(Name=tagged_name))
    assert missing == ("ResourceNotFoundException", f"Schedule {tagged_name} does not exist."), (
        f"GetSchedule on the rejected schedule answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
