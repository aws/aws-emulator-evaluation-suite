"""deploy-instance-refresh-policy-eleven-alarms-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-instance-refresh-policy-eleven-alarms-rejected"
GROUP = "deploy"
SERVICES = ["autoscaling", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ALARMS = 11
_TOO_MANY = (
    "The CloudWatch alarm specification contains more than the maximum allowed number of "
    "alarms (10). (Service: AutoScaling, Status Code: 400, Request ID: <id>) "
    "(SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _alarm(name, group):
    return {"Type": "AWS::CloudWatch::Alarm", "Properties": {
        "AlarmName": name, "Namespace": "AWS/EC2", "MetricName": "CPUUtilization",
        "Dimensions": [{"Name": "AutoScalingGroupName", "Value": group}],
        "Statistic": "Average", "Period": 60, "EvaluationPeriods": 1, "Threshold": 95,
        "ComparisonOperator": "GreaterThanThreshold", "TreatMissingData": "notBreaching"}}


def _stack_body(group, lt_name, alarm_names, instance_type, watched):
    """Eleven alarms, and an empty group whose instance-refresh policy watches ``watched`` of them."""
    resources = {f"Watch{i}": _alarm(n, group) for i, n in enumerate(alarm_names)}
    resources.update({
        "Vnet": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.86.0.0/16"}},
        "Sub": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vnet"}, "CidrBlock": "10.86.7.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
        "Tmpl": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
            "LaunchTemplateName": lt_name,
            "LaunchTemplateData": {"ImageId": {"Ref": "Ami"}, "InstanceType": instance_type}}},
        "Pool": {
            "Type": "AWS::AutoScaling::AutoScalingGroup",
            "UpdatePolicy": {"AutoScalingInstanceRefresh": {
                "Strategy": "Rolling",
                "Preferences": {"AlarmSpecification": {"Alarms": alarm_names[:watched]}}}},
            "Properties": {
                "AutoScalingGroupName": group,
                "MinSize": "0", "MaxSize": "1", "DesiredCapacity": "0",
                "VPCZoneIdentifier": [{"Ref": "Sub"}],
                "LaunchTemplate": {"LaunchTemplateId": {"Ref": "Tmpl"},
                                   "Version": {"Fn::GetAtt": ["Tmpl", "LatestVersionNumber"]}},
            }},
    })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Ami": {"Type": "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>",
                               "Default": _AL2023}},
        "Resources": resources,
        "Outputs": {"TmplVersion": {"Value": {"Fn::GetAtt": ["Tmpl", "LatestVersionNumber"]}}},
    })


def _version(asg, group):
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(rows) == 1, f"DescribeAutoScalingGroups returned {len(rows)} groups for the name"
    return rows[0]["LaunchTemplate"]["Version"]


def _refresh_rows(asg, group):
    """All of the group's instance refreshes, paged by NextToken."""
    rows, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = asg.describe_instance_refreshes(AutoScalingGroupName=group, **kw)
        rows.extend(page["InstanceRefreshes"])
        token = page.get("NextToken")
        if not token:
            return rows


def _states(cw, names):
    """StateValue of each named alarm, by DescribeAlarms on those names."""
    found = paginate(cw, "describe_alarms", "MetricAlarms", AlarmNames=list(names))
    return {a["AlarmName"]: a["StateValue"] for a in found}


def _watched(refresh):
    return sorted(refresh.get("Preferences", {}).get("AlarmSpecification", {}).get("Alarms", []))


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance-refresh update policy naming 11 alarms fails the update that would refresh the
    group and rolls it back; the same update naming 10 of them refreshes it watching those 10.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-updatepolicy.html
    """
    cf = ctx.client("cloudformation")
    asg = ctx.client("autoscaling")
    cw = ctx.client("cloudwatch")
    stack = ctx.unique_name("sim2real-xsvc-alarmcap-")
    group = ctx.unique_name("sim2real-xsvc-alarmcap-g-")
    lt_name = ctx.unique_name("sim2real-xsvc-alarmcap-lt-")
    base = ctx.unique_name("sim2real-xsvc-alarmcap-a-")
    names = [f"{base}-{i:02d}" for i in range(_ALARMS)]

    stack_id = create_stack(ctx, cf, stack, _stack_body(group, lt_name, names, "t3.micro", 10))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"create ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert _version(asg, group) == "1", "the new group does not run launch template version 1"

    # A refresh refuses to start while a watched alarm has no data yet, so every alarm is put in
    # OK first; missing data stays OK under notBreaching.
    for n in names:
        cw.set_alarm_state(AlarmName=n, StateValue="OK", StateReason="no data is expected")
    until(lambda: _states(cw, names), lambda st: st == {n: "OK" for n in names}, timeout_s=120.0)

    # One break: the launch-template update names all 11 alarms.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_stack_body(group, lt_name, names, "t3.small", _ALARMS))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"the 11-alarm update ended {status!r}: {decisive_rows(events)!r}"
    )
    got = handler_reason(failed_reason(events, "Pool", "UPDATE_FAILED"), ctx.account)
    assert got == _TOO_MANY, f"group handler refusal {got!r}, expected {_TOO_MANY!r}"
    version, prior = _version(asg, group), _refresh_rows(asg, group)
    eleven = [r["InstanceRefreshId"] for r in prior if len(_watched(r)) == _ALARMS]
    assert (version, eleven) == ("1", []), (
        f"after the refused update the group runs version {version!r}; "
        f"{len(eleven)} refresh(es) watched all {_ALARMS} alarms"
    )

    # The legal neighbour: the identical update naming ten alarms refreshes the group.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_stack_body(group, lt_name, names, "t3.small", 10))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"the 10-alarm update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    known = {r["InstanceRefreshId"] for r in prior}
    fresh = [(r["Status"], _watched(r)) for r in _refresh_rows(asg, group)
             if r["InstanceRefreshId"] not in known]
    assert fresh == [("Successful", sorted(names[:10]))], (
        f"the 10-alarm update ran {len(fresh)} refresh(es): "
        f"{[(s, len(w)) for s, w in fresh]!r}"
    )
    version, latest = _version(asg, group), stack_outputs(cf, stack_id)["TmplVersion"]
    assert (version != "1", version) == (True, latest), (
        f"the group runs version {version!r}; the template's latest version is {latest!r}"
    )

    delete_stack(cf, stack_id)
    left = until(lambda: asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group])["AutoScalingGroups"], lambda r: not r, timeout_s=180.0)
    assert left == [], f"{len(left)} group(s) still describe after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
