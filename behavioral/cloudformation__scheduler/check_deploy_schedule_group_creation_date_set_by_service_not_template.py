"""deploy-schedule-group-creation-date-set-by-service-not-template."""
from __future__ import annotations

import datetime as dt
import json
import time

from behavioral_harness import tags

CHECK = "deploy-schedule-group-creation-date-set-by-service-not-template"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]

_TEMPLATE_DATE = "2020-01-01T00:00:00Z"
_ATTRS = ("Arn", "CreationDate", "LastModificationDate", "State")


def _wait_out(cf, stack_id, limit_s=360.0):
    """DescribeStacks until the status is no longer *_IN_PROGRESS; return the stack."""
    stop = time.monotonic() + limit_s
    while True:
        st = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not st["StackStatus"].endswith("_IN_PROGRESS"):
            return st
        if time.monotonic() >= stop:
            raise AssertionError(f"stack still {st['StackStatus']!r} after {limit_s:.0f}s")
        time.sleep(2)


def _tear(cf, stack_id):
    """Delete the stack and require DELETE_COMPLETE."""
    if _wait_out(cf, stack_id)["StackStatus"] == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    end = _wait_out(cf, stack_id)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _iso(text):
    """An ISO-8601 output value with a trailing Z as an aware datetime."""
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx):
    """CreationDate of a ScheduleGroup is the service's own: a template value for it is ignored, and
    Fn::GetAtt returns the creation time GetScheduleGroup reports.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-scheduler-schedulegroup.html
    """
    cf = ctx.client("cloudformation")
    sched = ctx.client("scheduler")
    name = ctx.unique_name("sim2real-xsvc-grpdate")
    doc = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Folder": {"Type": "AWS::Scheduler::ScheduleGroup",
                                 "Properties": {"Name": name, "CreationDate": _TEMPLATE_DATE}}},
        "Outputs": {a: {"Value": {"Fn::GetAtt": ["Folder", a]}} for a in _ATTRS},
    }
    before = dt.datetime.now(dt.timezone.utc)
    box = {}
    ctx.on_cleanup(lambda: box.get("sid") and _tear(cf, box["sid"]))
    box["sid"] = cf.create_stack(StackName=name, TemplateBody=json.dumps(doc),
                                 Tags=[{"Key": "sim2real", "Value": name}])["StackId"]

    stack = _wait_out(cf, box["sid"])
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"stack ended {stack['StackStatus']!r}"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert sorted(outputs) == sorted(_ATTRS), f"stack outputs were {outputs!r}"
    physical = cf.describe_stack_resource(StackName=box["sid"], LogicalResourceId="Folder")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == name, (
        f"group physical id {physical['StackResourceDetail']['PhysicalResourceId']!r}"
    )

    group = sched.get_schedule_group(Name=name)
    created = group["CreationDate"].astimezone(dt.timezone.utc)
    assert _iso(outputs["CreationDate"]) == created, (
        f"GetAtt CreationDate {outputs['CreationDate']!r} vs GetScheduleGroup {created!r}"
    )
    assert created != _iso(_TEMPLATE_DATE), f"the template's CreationDate was stored: {created!r}"
    window = dt.timedelta(minutes=10)
    assert before - window <= created <= dt.datetime.now(dt.timezone.utc) + window, (
        f"CreationDate {created!r} is not the time of this create (started {before!r})"
    )
    modified = group["LastModificationDate"].astimezone(dt.timezone.utc)
    assert _iso(outputs["LastModificationDate"]) == modified, (
        f"GetAtt LastModificationDate {outputs['LastModificationDate']!r} vs API {modified!r}"
    )
    assert (outputs["State"], group["State"]) == ("ACTIVE", "ACTIVE"), (
        f"State output {outputs['State']!r}, API {group['State']!r}"
    )
    assert outputs["Arn"] == group["Arn"] and group["Arn"].endswith(f":schedule-group/{name}"), (
        f"Arn output {outputs['Arn']!r} vs API {group['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
