"""deploy-schedule-template-arn-ignored-getatt-yields-service-arn."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-template-arn-ignored-getatt-yields-service-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]


def _final_status(cf, stack_id: str, budget_s: float = 480.0) -> str:
    """The stack's status once no operation on it is in progress."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack is {status!r} after {budget_s:.0f}s")
        time.sleep(5)


def _delete_stack(cf, stack_id: str) -> None:
    """Remove the stack; any end other than DELETE_COMPLETE raises."""
    cf.delete_stack(StackName=stack_id)
    status = _final_status(cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended in {status!r}")


def _delete_schedule(sch, name: str) -> None:
    """Delete this check's schedule if the stack left it behind."""
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _error_of(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; raises when it succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but answered {answer!r}")


def _schedule_gone(sch, name: str, budget_s: float = 120.0) -> tuple[str, str]:
    """Poll GetSchedule for ``name`` until it is refused, and return the refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sch.get_schedule(Name=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"schedule {name!r} is still readable after {budget_s:.0f}s")
        time.sleep(3)


def _template(name: str, supplied_arn: str, fire_at: str) -> str:
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                       "Resource": {"Fn::GetAtt": ["Inbox", "Arn"]}}],
    }
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Inbox": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": name}},
            "Invoker": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": trust,
                    "Policies": [{"PolicyName": "send-to-inbox", "PolicyDocument": send}],
                },
            },
            "Timer": {
                "Type": "AWS::Scheduler::Schedule",
                "Properties": {
                    "Name": name,
                    "Arn": supplied_arn,
                    "State": "DISABLED",
                    "ScheduleExpression": f"at({fire_at})",
                    "FlexibleTimeWindow": {"Mode": "OFF"},
                    "Target": {"Arn": {"Fn::GetAtt": ["Inbox", "Arn"]},
                               "RoleArn": {"Fn::GetAtt": ["Invoker", "Arn"]},
                               "Input": "{\"from\": \"timer\"}"},
                },
            },
        },
        "Outputs": {
            "TimerArn": {"Value": {"Fn::GetAtt": ["Timer", "Arn"]}},
            "TimerRef": {"Value": {"Ref": "Timer"}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Schedule's Arn is set by Scheduler: an Arn written into the template is not applied, and
    Fn::GetAtt Arn returns the ARN of the schedule's own name in the default group.
    """
    cf = ctx.client("cloudformation")
    sch = ctx.client("scheduler")
    stack = ctx.unique_name("sim2real-xsvc-scarn-")
    other = f"{stack}-elsewhere"
    supplied = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/default/{other}"
    # A one-time expression a month ahead on a DISABLED schedule: it never fires in the check.
    fire_at = (datetime.datetime.now(datetime.timezone.utc)
               + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S")

    ctx.on_cleanup(lambda: _delete_schedule(sch, stack))
    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template(stack, supplied, fire_at),
        Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cf, stack_id))

    status = _final_status(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended in {status!r}, expected CREATE_COMPLETE"

    partition = stack_id.split(":")[1]
    expected = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/default/{stack}"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    assert outs.get("TimerRef") == stack, f"Ref of the schedule resolved to {outs.get('TimerRef')!r}"
    assert outs.get("TimerArn") != supplied, "Fn::GetAtt Arn echoed the Arn the template supplied"

    read = sch.get_schedule(Name=stack)
    seen = (outs.get("TimerArn") == expected, read["Arn"] == expected, read["GroupName"],
            read["State"], read["ScheduleExpression"])
    assert seen == (True, True, "default", "DISABLED", f"at({fire_at})"), (
        f"(GetAtt is minted ARN, GetSchedule is minted ARN, group, state, expression) = {seen!r}"
    )

    absent = _error_of(lambda: sch.get_schedule(Name=other))
    want = ("ResourceNotFoundException", f"Schedule {other} does not exist.")
    assert absent == want, f"reading the schedule the supplied Arn named gave {absent!r}"

    _delete_stack(cf, stack_id)
    after = _schedule_gone(sch, stack)
    want_after = ("ResourceNotFoundException", f"Schedule {stack} does not exist.")
    assert after == want_after, f"after the stack delete GetSchedule gave {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
