"""deploy-stack-tags-reach-group-not-schedule."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-tags-reach-group-not-schedule"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]

_EXTRA_TAG = ("cost-center", "ledger-4471")
_SCHEDULE_ARN_PATTERN = (
    r"arn:aws[a-z-]*:scheduler:[a-z0-9\-]+:\d{12}:schedule-group\/[0-9a-zA-Z-_.]+"
)


def _until_done(cf, stack_id, cap_s=420.0):
    """Status of the stack once it is out of every *_IN_PROGRESS state."""
    stop = time.monotonic() + cap_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() >= stop:
            raise AssertionError(f"stack still {status!r} after {cap_s:.0f}s")
        time.sleep(2)


def _destroy(cf, stack_id):
    """Delete the stack by id; anything but DELETE_COMPLETE raises."""
    if _until_done(cf, stack_id) == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    final = _until_done(cf, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _error_of(fn):
    """(code, message) of the ClientError ``fn`` raises; returning normally fails the check."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got {value!r}")


def _template(name):
    """A group with no Tags property and a DISABLED schedule in it, aimed at the stack's queue."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Folder": {"Type": "AWS::Scheduler::ScheduleGroup", "Properties": {"Name": name}},
            "Mailbox": {"Type": "AWS::SQS::Queue"},
            "Caller": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"Service": "scheduler.amazonaws.com"},
                    }]},
                    "Policies": [{"PolicyName": "send", "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                                       "Resource": {"Fn::GetAtt": ["Mailbox", "Arn"]}}],
                    }}],
                },
            },
            "Tick": {
                "Type": "AWS::Scheduler::Schedule",
                "Properties": {
                    "Name": name,
                    "GroupName": {"Ref": "Folder"},
                    "ScheduleExpression": "cron(0 3 ? * MON *)",
                    "State": "DISABLED",
                    "FlexibleTimeWindow": {"Mode": "OFF"},
                    "Target": {"Arn": {"Fn::GetAtt": ["Mailbox", "Arn"]},
                               "RoleArn": {"Fn::GetAtt": ["Caller", "Arn"]}},
                },
            },
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx):
    """Stack tags and CloudFormation's system tags land on a ScheduleGroup the template leaves
    untagged; its Schedule deploys untagged, because a schedule ARN cannot carry tags at all.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-scheduler-schedulegroup.html
    """
    cf = ctx.client("cloudformation")
    sched = ctx.client("scheduler")
    name = ctx.unique_name("sim2real-xsvc-stktag")
    created = {}
    ctx.on_cleanup(lambda: created.get("id") and _destroy(cf, created["id"]))
    created["id"] = cf.create_stack(
        StackName=name, TemplateBody=_template(name), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": name}, {"Key": _EXTRA_TAG[0], "Value": _EXTRA_TAG[1]}],
    )["StackId"]
    stack_id = created["id"]

    status = _until_done(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack carrying tags ended {status!r}"

    group_arn = sched.get_schedule_group(Name=name)["Arn"]
    expected = {"sim2real": name, _EXTRA_TAG[0]: _EXTRA_TAG[1],
                "aws:cloudformation:stack-name": name,
                "aws:cloudformation:stack-id": stack_id,
                "aws:cloudformation:logical-id": "Folder"}
    seen = {}
    for _ in range(10):
        seen = {t["Key"]: t["Value"]
                for t in sched.list_tags_for_resource(ResourceArn=group_arn)["Tags"]}
        if seen == expected:
            break
        time.sleep(2)
    assert seen == expected, f"group tags {seen!r}, expected {expected!r}"

    schedule = sched.get_schedule(Name=name, GroupName=name)
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Tick")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == name, (
        f"schedule physical id {physical['StackResourceDetail']['PhysicalResourceId']!r}"
    )
    assert schedule["Arn"].endswith(f":schedule/{name}/{name}"), f"schedule arn {schedule['Arn']!r}"
    assert (schedule["GroupName"], schedule["State"]) == (name, "DISABLED"), (
        f"schedule read back {schedule!r}"
    )
    refused = _error_of(lambda: sched.list_tags_for_resource(ResourceArn=schedule["Arn"]))
    assert refused == (
        "ValidationException",
        f"1 validation error detected: Value '{schedule['Arn']}' at 'resourceArn' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: "
        f"{_SCHEDULE_ARN_PATTERN}",
    ), f"ListTagsForResource on the schedule answered {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
