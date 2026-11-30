"""deploy-schedule-group-ignores-a-templated-last-modification-date-and-getatt-resolves-it."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-schedule-group-ignores-a-templated-last-modification-date-and-getatt-resolves-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]

_STACK_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
}


def _template(group: str, extra: dict) -> str:
    props = {"Name": group, "Tags": [{"Key": "sim2real", "Value": CHECK}], **extra}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Group": {"Type": "AWS::Scheduler::ScheduleGroup", "Properties": props}},
        "Outputs": {
            "Created": {"Value": {"Fn::GetAtt": ["Group", "CreationDate"]}},
            "Modified": {"Value": {"Fn::GetAtt": ["Group", "LastModificationDate"]}},
            "State": {"Value": {"Fn::GetAtt": ["Group", "State"]}},
        },
    })


def _drop_stack(cfn, stack: str) -> None:
    """Delete the stack and wait until it is gone, so nothing it made outlives the check."""
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    deadline = time.monotonic() + 50
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack {stack!r} did not delete within 50 s: {status!r}")
        time.sleep(2)


def _change_set(ctx, cfn, stack: str, body: str) -> dict:
    """Create a CREATE change set for a new stack and poll it to a terminal status."""
    cfn.create_change_set(
        StackName=stack, ChangeSetName="initial", ChangeSetType="CREATE", TemplateBody=body,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda s=stack: _drop_stack(cfn, s))
    deadline = time.monotonic() + 120
    while True:
        cs = cfn.describe_change_set(StackName=stack, ChangeSetName="initial")
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set on {stack!r} still {cs['Status']!r} after 120 s")
        time.sleep(2)


def _stack_status(cfn, stack: str) -> dict:
    """Poll the stack until it leaves every in-progress state (never stopping on REVIEW)."""
    deadline = time.monotonic() + 300
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if desc["StackStatus"] in _STACK_TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack!r} still {desc['StackStatus']!r} after 300 s")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _stamp(when: dt.datetime) -> str:
    """The millisecond UTC form CloudFormation resolves a ScheduleGroup date attribute to."""
    utc = when.astimezone(dt.timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A ScheduleGroup template that sets the read-only LastModificationDate still deploys; the
    service's own dates win, and GetAtt resolves CreationDate, LastModificationDate and State to them.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-scheduler-schedulegroup.html
    """
    cfn = ctx.client("cloudformation")
    scheduler = ctx.client("scheduler")
    stack = ctx.unique_name("sim2real-xsvc-sglm-")
    group_name = ctx.unique_name("sim2real-xsvc-sglm-")

    forced = "2020-01-01T00:00:00Z"
    before = dt.datetime.now(dt.timezone.utc)
    cs = _change_set(ctx, cfn, stack, _template(group_name, {"LastModificationDate": forced}))
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    cfn.execute_change_set(StackName=stack, ChangeSetName="initial")
    desc = _stack_status(cfn, stack)
    assert desc["StackStatus"] == "CREATE_COMPLETE", f"stack ended {desc['StackStatus']!r}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in desc["Outputs"]}

    group = scheduler.get_schedule_group(Name=group_name)
    created, modified = group["CreationDate"], group["LastModificationDate"]
    # clock skew allowance between this host and the service
    floor = before - dt.timedelta(seconds=30)
    assert created >= floor and modified >= floor, (
        f"group dates {created.isoformat()!r}/{modified.isoformat()!r} predate the deploy at "
        f"{before.isoformat()!r}; the templated {forced!r} was not ignored"
    )
    assert modified == created, (
        f"a fresh group's LastModificationDate {modified.isoformat()!r} differs from its "
        f"CreationDate {created.isoformat()!r}"
    )
    want = {"Created": _stamp(created), "Modified": _stamp(modified), "State": group["State"]}
    assert outputs == want, f"GetAtt outputs {outputs!r}, Scheduler reports {want!r}"
    assert group["State"] == "ACTIVE", f"group state {group['State']!r}"

    _drop_stack(cfn, stack)
    gone = _refusal(lambda: scheduler.get_schedule_group(Name=group_name))
    assert gone == (
        "ResourceNotFoundException", f"Schedule group {group_name} does not exist."
    ), f"after the stack delete the group read answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
