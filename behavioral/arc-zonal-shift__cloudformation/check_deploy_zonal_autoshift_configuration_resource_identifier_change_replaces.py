"""deploy-zonal-autoshift-configuration-resource-identifier-change-replaces."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-zonal-autoshift-configuration-resource-identifier-change-replaces"
GROUP = "deploy"
SERVICES = ["arc-zonal-shift", "cloudformation"]

_STACK_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_CHANGE_SET_DONE = frozenset({"CREATE_COMPLETE", "FAILED", "DELETE_COMPLETE", "DELETE_FAILED"})


def _settle(read, done, budget_s, what):
    """Poll ``read()`` every 2 s until it returns a value in ``done``; raise when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value in done:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _stack_status(cfn, stack_id):
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _failures(cfn, stack_id):
    rows = [
        e for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
        for e in page["StackEvents"]
    ]
    return [(e["LogicalResourceId"], e["ResourceStatus"]) for e in rows
            if e["ResourceStatus"].endswith("_FAILED")]


def _remove_stack(cfn, stack_id):
    status = _stack_status(cfn, stack_id)
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _settle(lambda: _stack_status(cfn, stack_id), _STACK_DONE, 900.0, "stack")
    cfn.delete_stack(StackName=stack_id)
    final = _settle(lambda: _stack_status(cfn, stack_id),
                    {"DELETE_COMPLETE", "DELETE_FAILED"}, 900.0, "stack delete")
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}: {_failures(cfn, stack_id)!r}")


def _template(label, target, blocked_dates=None):
    """Two zonal-shift NLBs, one alarm, and an autoshift configuration on ``target``."""
    tag = [{"Key": "sim2real", "Value": label}]
    zone = lambda i: {"Fn::Select": [i, {"Fn::GetAZs": ""}]}  # noqa: E731
    practice = {"OutcomeAlarms": [{"Type": "CLOUDWATCH",
                                   "AlarmIdentifier": {"Fn::GetAtt": ["Outcome", "Arn"]}}]}
    if blocked_dates:
        practice["BlockedDates"] = blocked_dates
    res = {
        "Net": {"Type": "AWS::EC2::VPC",
                "Properties": {"CidrBlock": "10.83.0.0/16", "Tags": tag}},
        "LeftSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.10.0/24", "AvailabilityZone": zone(0),
            "Tags": tag}},
        "RightSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.20.0/24", "AvailabilityZone": zone(1),
            "Tags": tag}},
        "Outcome": {"Type": "AWS::CloudWatch::Alarm", "Properties": {
            "Namespace": "AWS/NetworkELB", "MetricName": "UnHealthyHostCount",
            "Statistic": "Maximum", "Period": 60, "EvaluationPeriods": 1, "Threshold": 1,
            "ComparisonOperator": "GreaterThanOrEqualToThreshold", "ActionsEnabled": False}},
        "Autoshift": {"Type": "AWS::ARCZonalShift::ZonalAutoshiftConfiguration", "Properties": {
            "ResourceIdentifier": {"Ref": target}, "PracticeRunConfiguration": practice}},
    }
    for lb in ("First", "Second"):
        res[lb] = {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {
            "Type": "network", "Scheme": "internal",
            "Subnets": [{"Ref": "LeftSubnet"}, {"Ref": "RightSubnet"}],
            "LoadBalancerAttributes": [{"Key": "zonal_shift.config.enabled", "Value": "true"}],
            "Tags": tag}}
    outputs = {
        "First": {"Value": {"Ref": "First"}},
        "Second": {"Value": {"Ref": "Second"}},
        "Alarm": {"Value": {"Fn::GetAtt": ["Outcome", "Arn"]}},
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res,
                       "Outputs": outputs})


def _change(cfn, stack_id, name, body):
    """Create an UPDATE change set and return the Autoshift resource change once it is ready."""
    cs = cfn.create_change_set(StackName=stack_id, ChangeSetName=name, TemplateBody=body,
                               ChangeSetType="UPDATE")["Id"]
    status = _settle(lambda: cfn.describe_change_set(ChangeSetName=cs)["Status"],
                     _CHANGE_SET_DONE, 300.0, f"change set {name}")
    assert status == "CREATE_COMPLETE", f"change set {name} ended {status!r}"
    changes = [
        c["ResourceChange"]
        for page in cfn.get_paginator("describe_change_set").paginate(ChangeSetName=cs)
        for c in page["Changes"]
    ]
    mine = [c for c in changes if c["LogicalResourceId"] == "Autoshift"]
    assert len(mine) == 1, f"change set {name} lists Autoshift changes {changes!r}"
    return cs, mine[0]


def _outcome_alarms(arc, arn):
    found = arc.get_managed_resource(resourceIdentifier=arn)
    return (found.get("practiceRunConfiguration") or {}).get("outcomeAlarms") or []


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Pointing a ZonalAutoshiftConfiguration at another resource replaces it: the change set says
    so, the new NLB gains the practice run configuration and the old NLB loses it.
    """
    cfn = ctx.client("cloudformation")
    arc = ctx.client("arc-zonal-shift")
    stack = ctx.unique_name("sim2real-arcrepl-")

    created = {}
    ctx.on_cleanup(lambda: created and _remove_stack(cfn, created["id"]))
    created["id"] = cfn.create_stack(
        StackName=stack, TemplateBody=_template(stack, "First"),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    stack_id = created["id"]
    status = _settle(lambda: _stack_status(cfn, stack_id), _STACK_DONE, 1200.0, "stack create")
    assert status == "CREATE_COMPLETE", f"create ended {status!r}: {_failures(cfn, stack_id)!r}"

    out = {o["OutputKey"]: o["OutputValue"]
           for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    first, second, alarm = out["First"], out["Second"], out["Alarm"]
    region = re.escape(ctx.region)
    nlb_form = (
        rf"arn:aws:elasticloadbalancing:{region}:{ctx.account}:"
        r"loadbalancer/net/[^/]+/[0-9a-f]{16}"
    )
    for label, value in (("First", first), ("Second", second)):
        assert re.fullmatch(nlb_form, value), f"{label} output has an unexpected form: {value!r}"
    assert first != second, "the two load balancers share one ARN"
    alarm_form = rf"arn:aws:cloudwatch:{region}:{ctx.account}:alarm:.+"
    assert re.fullmatch(alarm_form, alarm), f"Alarm output has an unexpected form: {alarm!r}"
    want = [{"type": "CLOUDWATCH", "alarmIdentifier": alarm}]
    assert _outcome_alarms(arc, first) == want, f"first NLB alarms {_outcome_alarms(arc, first)!r}"

    # Control: an in-place property change is not a replacement.
    cs, change = _change(cfn, stack_id, "blocked-dates", _template(stack, "First", ["2031-01-06"]))
    got = (change["Action"], change["Replacement"])
    assert got == ("Modify", "False"), f"adding BlockedDates planned {got!r}"
    cfn.delete_change_set(ChangeSetName=cs)

    cs, change = _change(cfn, stack_id, "move-target", _template(stack, "Second"))
    got = (change["Action"], change["Replacement"], change["PhysicalResourceId"])
    assert got == ("Modify", "True", first), f"retargeting planned {got!r}"
    recreate = {d["Target"]["Name"]: d["Target"]["RequiresRecreation"]
                for d in change["Details"] if d["Target"].get("Attribute") == "Properties"}
    assert recreate.get("ResourceIdentifier") == "Always", (
        f"ResourceIdentifier recreation in the plan: {recreate!r}"
    )

    cfn.execute_change_set(ChangeSetName=cs)
    status = _settle(lambda: _stack_status(cfn, stack_id),
                     {"UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
                      "UPDATE_FAILED"}, 900.0, "stack update")
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}: {_failures(cfn, stack_id)!r}"

    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Autoshift"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == second, "Autoshift physical id is not the second NLB's ARN"
    assert _outcome_alarms(arc, second) == want, (
        f"second NLB alarms {_outcome_alarms(arc, second)!r}"
    )
    left_behind = _outcome_alarms(arc, first)
    assert left_behind == [], f"the replaced configuration left alarms {left_behind!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
