"""deploy-schedule-group-templated-deleting-state-ignored-and-group-accepts-schedules."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-group-templated-deleting-state-ignored-and-group-accepts-schedules"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with _refusal; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _template(group: str) -> str:
    """One ScheduleGroup whose template claims the service-owned State is DELETING."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pool": {"Type": "AWS::Scheduler::ScheduleGroup", "Properties": {
            "Name": group,
            "State": "DELETING",
            "Tags": [{"Key": "sim2real-group", "Value": group}],
        }}},
        "Outputs": {
            "PoolRef": {"Value": {"Ref": "Pool"}},
            "PoolArn": {"Value": {"Fn::GetAtt": ["Pool", "Arn"]}},
            "PoolState": {"Value": {"Fn::GetAtt": ["Pool", "State"]}},
        },
    })


def _queue(ctx, sqs) -> str:
    """An SQS queue of the check's own as the schedule's target; returns its ARN."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-sgst-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]

    def drop() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    ctx.on_cleanup(drop)
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]


def _sender_role(ctx, iam, queue_arn: str) -> str:
    """A role EventBridge Scheduler may assume in this account to send to ``queue_arn`` only."""
    role = ctx.unique_name("sim2real-xsvc-sgst-r-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        try:
            iam.delete_role(RoleName=role)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_role)
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="deliver", PolicyDocument=json.dumps(allow))

    def drop_policy() -> None:
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="deliver")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_policy)
    return arn


def _schedule_in(sch, name: str, group: str, target: dict) -> None:
    """CreateSchedule in ``group``, retried with backoff while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            sch.create_schedule(
                Name=name, GroupName=group, ScheduleExpression="rate(1 day)", State="DISABLED",
                FlexibleTimeWindow={"Mode": "OFF"}, Target=target,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ScheduleGroup template that sets the read-only State to DELETING deploys an ACTIVE group:
    GetAtt, GetScheduleGroup and ListScheduleGroups say ACTIVE, and the group accepts a schedule.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-scheduler-schedulegroup.html
    """
    cf = ctx.client("cloudformation")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")

    queue_arn = _queue(ctx, sqs)
    role_arn = _sender_role(ctx, iam, queue_arn)

    stack = ctx.unique_name("sim2real-xsvc-sgst-")
    group = ctx.unique_name("sim2real-xsvc-sgst-g-")
    stack_id = create_stack(ctx, cf, stack, _template(group))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule-group/{group}"

    listed = until(
        lambda: paginate(sch, "list_schedule_groups", "ScheduleGroups", NamePrefix=group),
        lambda items: any(g["Name"] == group for g in items),
    )
    mine = [g for g in listed if g["Name"] == group]
    assert [(g["Name"], g["Arn"], g["State"]) for g in mine] == [(out["PoolRef"], arn, "ACTIVE")], (
        f"ListScheduleGroups shows {mine!r}; Ref {out['PoolRef']!r}, expected {arn!r} ACTIVE"
    )
    got = sch.get_schedule_group(Name=group)
    assert (got["Arn"], got["State"]) == (arn, "ACTIVE"), (
        f"GetScheduleGroup reads Arn/State {got['Arn']!r}/{got['State']!r}, expected ACTIVE"
    )
    assert (out["PoolArn"], out["PoolState"]) == (arn, "ACTIVE"), (
        f"GetAtt Arn/State resolved to {out['PoolArn']!r}/{out['PoolState']!r}, expected ACTIVE"
    )
    group_tags = {t["Key"]: t["Value"] for t in sch.list_tags_for_resource(ResourceArn=arn)["Tags"]}
    want_tags = {
        "sim2real": stack, "sim2real-group": group,
        "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": "Pool",
    }
    assert group_tags == want_tags, f"group tags {sorted(group_tags)!r}, expected {sorted(want_tags)!r}"

    # A group really in DELETING refuses new schedules; this one takes one.
    schedule = ctx.unique_name("sim2real-xsvc-sgst-s-")
    target = {"Arn": queue_arn, "RoleArn": role_arn, "Input": json.dumps({"check": CHECK})}
    _schedule_in(sch, schedule, group, target)

    def drop_schedule() -> None:
        try:
            sch.delete_schedule(Name=schedule, GroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop_schedule)
    made = sch.get_schedule(Name=schedule, GroupName=group)
    assert (made["GroupName"], made["State"], made["Target"]["Arn"]) == (
        group, "DISABLED", queue_arn
    ), f"the schedule reads {made['GroupName']!r}/{made['State']!r}/{made['Target']['Arn']!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: sch.get_schedule_group(Name=group))
    gone = _refusal(lambda: sch.get_schedule_group(Name=group))
    assert gone == ("ResourceNotFoundException", f"Schedule group {group} does not exist."), (
        f"the read answered {gone!r}"
    )
    # The schedule went with its group: reading it names the missing group.
    gone = _refusal(lambda: sch.get_schedule(Name=schedule, GroupName=group))
    assert gone == ("ResourceNotFoundException", f"Schedule group {group} does not exist."), (
        f"the read answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
