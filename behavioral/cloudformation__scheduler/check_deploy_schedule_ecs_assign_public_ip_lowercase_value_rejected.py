"""deploy-schedule-ecs-assign-public-ip-lowercase-value-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-ecs-assign-public-ip-lowercase-value-rejected"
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


# ---- Check-specific: the template, then run(). ----

_LEGAL = "DISABLED"
_CASE_FOLDED = "enabled"  # ENABLED is legal; the enum is case-sensitive


def _ecs_schedule_template(schedule_name, assign_public_ip):
    """A disabled Fargate-target schedule in the stack's own subnet; only AssignPublicIp varies."""
    task_definition = {"Fn::Sub": "arn:${AWS::Partition}:ecs:${AWS::Region}:${AWS::AccountId}:"
                                  f"task-definition/{schedule_name}-td:1"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.61.0.0/16"}},
            "TaskSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.61.4.0/24"}},
            "Invoker": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "scheduler.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
                }]},
                "Policies": [{"PolicyName": "start-one-task", "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "ecs:RunTask",
                                   "Resource": task_definition}],
                }}],
            }},
            "Launcher": {"Type": "AWS::Scheduler::Schedule", "Properties": {
                "Name": schedule_name,
                "ScheduleExpression": "rate(30 days)",
                "State": "DISABLED",
                "FlexibleTimeWindow": {"Mode": "OFF"},
                "Target": {
                    "Arn": {"Fn::Sub": "arn:${AWS::Partition}:ecs:${AWS::Region}:"
                                       f"${{AWS::AccountId}}:cluster/{schedule_name}-c"},
                    "RoleArn": {"Fn::GetAtt": ["Invoker", "Arn"]},
                    "EcsParameters": {
                        "TaskDefinitionArn": task_definition,
                        "LaunchType": "FARGATE",
                        "NetworkConfiguration": {"AwsvpcConfiguration": {
                            "Subnets": [{"Ref": "TaskSubnet"}],
                            "AssignPublicIp": assign_public_ip,
                        }},
                    },
                },
            }},
        },
        "Outputs": {"SubnetId": {"Value": {"Ref": "TaskSubnet"}}},
    })


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A schedule whose ECS target sets AssignPublicIp to lowercase 'enabled' fails to deploy and no
    schedule exists, while the same template with DISABLED deploys and reads back through Scheduler.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-scheduler-schedule-awsvpcconfiguration.html
    """
    cf = ctx.client("cloudformation")
    sched = ctx.client("scheduler")
    good = ctx.unique_name("sim2real-xsvc-apip-ok-")
    bad = ctx.unique_name("sim2real-xsvc-apip-no-")

    good_id = create_stack(ctx, cf, good, _ecs_schedule_template(good, _LEGAL),
                           Capabilities=["CAPABILITY_IAM"])
    bad_id = create_stack(ctx, cf, bad, _ecs_schedule_template(bad, _CASE_FOLDED),
                          Capabilities=["CAPABILITY_IAM"])

    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    subnet = stack_outputs(cf, good_id)["SubnetId"]
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"stack output SubnetId {subnet!r}"
    listed = [s["Name"] for s in paginate(sched, "list_schedules", "Schedules", NamePrefix=good)]
    assert listed == [good], f"ListSchedules by the control's name returned {listed!r}"
    stored = sched.get_schedule(Name=good)
    ecs = stored["Target"]["EcsParameters"]
    got = (stored["State"], ecs.get("LaunchType"), ecs.get("NetworkConfiguration"))
    want = ("DISABLED", "FARGATE",
            {"awsvpcConfiguration": {"Subnets": [subnet], "AssignPublicIp": _LEGAL}})
    assert got == want, f"control schedule reads {got!r}, expected {want!r}"

    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack with {_CASE_FOLDED!r} ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want_rows = [(
        "Launcher", "PROPERTY_VALIDATION", "FAILED", "FAIL",
        f"{_CASE_FOLDED} is not a valid enum value. Supported values: [ENABLED, DISABLED]",
        "/Resources/Launcher/Properties/Target/EcsParameters/NetworkConfiguration"
        "/AwsvpcConfiguration/AssignPublicIp",
    )]
    assert rows == want_rows, f"validation rows {rows!r}, expected {want_rows!r}"
    # Refused before provisioning: only the stack itself has decisive rows, no resource was tried.
    decided = decisive_rows(stack_events(cf, bad_id))
    assert decided == [(bad, "CREATE_FAILED"), (bad, "ROLLBACK_COMPLETE")], (
        f"refused stack's decisive rows {decided!r}"
    )

    listed = [s["Name"] for s in paginate(sched, "list_schedules", "Schedules", NamePrefix=bad)]
    assert listed == [], f"ListSchedules by the refused schedule's name returned {listed!r}"
    try:
        found = sched.get_schedule(Name=bad)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        missing = ("ResourceNotFoundException", f"Schedule {bad} does not exist.")
        assert err == missing, f"GetSchedule on the refused name answered {err!r}, not {missing!r}"
    else:
        raise AssertionError(f"the refused schedule exists: {found.get('Arn')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
