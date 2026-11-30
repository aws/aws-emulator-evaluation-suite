"""deploy-cfn-ec2-later-failure-rolls-back-eni-before-its-security-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-later-failure-rolls-back-eni-before-its-security-group"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_VPC_CIDR = "10.83.0.0/16"
_SUBNET_CIDR = "10.83.4.0/24"
# A block outside the VPC's range: EC2 refuses the subnet when the handler calls CreateSubnet.
_OUTSIDE_CIDR = "10.84.4.0/24"
_BUILT = ["Vpc", "Subnet", "Sg", "Eni"]

_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<text>.*) \(Service: (?P<svc>\w+), '
    r'Status Code: (?P<http>\d+), Request ID: [^)]*\)(?: \(SDK Attempt Count: \d+\))?" '
    r'\(RequestToken: [^,]*, HandlerErrorCode: (?P<kind>\w+)\)$'
)


def _template(token: str, with_failure: bool) -> str:
    """VPC, subnet, security group and an ENI using both; optionally a subnet that must fail."""
    tag = [{"Key": "sim2real", "Value": token}]
    resources = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR, "Tags": tag}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": _SUBNET_CIDR,
            "AvailabilityZone": {"Ref": "Az"}, "Tags": tag}},
        "Sg": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real eni rollback", "VpcId": {"Ref": "Vpc"}, "Tags": tag}},
        "Eni": {"Type": "AWS::EC2::NetworkInterface", "Properties": {
            "SubnetId": {"Ref": "Subnet"}, "GroupSet": [{"Ref": "Sg"}],
            "Description": "sim2real eni rollback", "Tags": tag}},
    }
    if with_failure:
        resources["Bad"] = {"Type": "AWS::EC2::Subnet", "DependsOn": "Eni", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": _OUTSIDE_CIDR,
            "AvailabilityZone": {"Ref": "Az"}, "Tags": tag}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Az": {"Type": "String"}},
        "Resources": resources,
    })


def _settle(cfn, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once it leaves every *_IN_PROGRESS status; backs off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait; anything but DELETE_COMPLETE raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise RuntimeError(
            f"stack delete ended {final['StackStatus']!r}: {final.get('StackStatusReason')!r}")


def _events(cfn, stack_id: str) -> list:
    """All stack events, oldest first."""
    out = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out.extend(page["StackEvents"])
    return out[::-1]


def _answer_once_gone(call, want: tuple, budget_s: float = 120.0) -> tuple:
    """(code, message) of ``call`` once it equals ``want``, or the last answer at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            got = ("<succeeded>", repr(call()))
        except ClientError as exc:
            err = exc.response.get("Error", {})
            got = (err.get("Code"), err.get("Message"))
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A resource failing after an ENI rolls the stack back to ROLLBACK_COMPLETE: the ENI is deleted
    before its security group, every resource ends DELETE_COMPLETE and EC2 knows neither id."""
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available availability zone"
    params = [{"ParameterKey": "Az", "ParameterValue": zones[0]}]

    stacks = {}
    for label, broken in (("ok", False), ("bad", True)):
        name = ctx.unique_name(f"sim2real-xsvc-enirb-{label}-")
        stack_id = cfn.create_stack(
            StackName=name, TemplateBody=_template(name, broken), Parameters=params,
            Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
        stacks[label] = stack_id

    # Control: the same estate without the failing resource deploys, and EC2 holds a real ENI
    # in the stack's subnet carrying the stack's security group.
    ok = _settle(cfn, stacks["ok"])
    assert ok["StackStatus"] == "CREATE_COMPLETE", (
        f"control stack ended {ok['StackStatus']!r} ({ok.get('StackStatusReason')!r})")
    phys = {r["LogicalResourceId"]: r["PhysicalResourceId"]
            for r in cfn.describe_stack_resources(StackName=stacks["ok"])["StackResources"]}
    enis = ec2.describe_network_interfaces(NetworkInterfaceIds=[phys["Eni"]])["NetworkInterfaces"]
    seen = [(n["SubnetId"] == phys["Subnet"], n["VpcId"] == phys["Vpc"],
             [g["GroupId"] for g in n["Groups"]] == [phys["Sg"]]) for n in enis]
    assert seen == [(True, True, True)], (
        f"control ENI: expected one interface in the stack's subnet and VPC with only the stack's "
        f"security group; matches (subnet, vpc, groups) were {seen!r}")

    # The broken twin rolls back, and only the late subnet failed.
    bad = _settle(cfn, stacks["bad"])
    events = _events(cfn, stacks["bad"])
    failures = [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
                for e in events if e["ResourceStatus"].endswith("_FAILED")
                and e["LogicalResourceId"] != e["StackName"]]
    assert bad["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"stack ended {bad['StackStatus']!r} ({bad.get('StackStatusReason')!r}); resource "
        f"failures: {failures!r}")
    assert [f[:2] for f in failures] == [("Bad", "CREATE_FAILED")], (
        f"expected only Bad to fail, and only at create; failures were {failures!r}")

    created = {e["LogicalResourceId"]: e["PhysicalResourceId"] for e in events
               if e["ResourceStatus"] == "CREATE_COMPLETE" and e["LogicalResourceId"] in _BUILT}
    assert sorted(created) == sorted(_BUILT), (
        f"resources completed before the failure: {sorted(created)!r}, expected {sorted(_BUILT)!r}")

    # Rollback order: the ENI is gone before deletion of its security group starts.
    def first(lid: str, status: str):
        return next((e["Timestamp"] for e in events
                     if e["LogicalResourceId"] == lid and e["ResourceStatus"] == status), None)

    eni_gone, sg_start = first("Eni", "DELETE_COMPLETE"), first("Sg", "DELETE_IN_PROGRESS")
    assert eni_gone is not None and sg_start is not None and eni_gone <= sg_start, (
        f"ENI DELETE_COMPLETE at {eni_gone!r}, security group DELETE_IN_PROGRESS at {sg_start!r}; "
        f"the interface must be deleted before its group")

    statuses = {r["LogicalResourceId"]: r["ResourceStatus"]
                for r in cfn.describe_stack_resources(StackName=stacks["bad"])["StackResources"]}
    want_statuses = {lid: "DELETE_COMPLETE" for lid in _BUILT + ["Bad"]}
    assert statuses == want_statuses, (
        f"resource statuses after rollback: {statuses!r}, expected {want_statuses!r}")

    # EC2's own answer for each rolled-back id.
    sg_id, eni_id = created["Sg"], created["Eni"]
    want_sg = ("InvalidGroup.NotFound", f"The security group '{sg_id}' does not exist")
    got_sg = _answer_once_gone(lambda: ec2.describe_security_groups(GroupIds=[sg_id]), want_sg)
    assert got_sg == want_sg, f"DescribeSecurityGroups for the rolled-back group: {got_sg!r}"
    want_eni = ("InvalidNetworkInterfaceID.NotFound",
                f"The networkInterface ID '{eni_id}' does not exist")
    got_eni = _answer_once_gone(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id]), want_eni)
    assert got_eni == want_eni, (
        f"DescribeNetworkInterfaces for the rolled-back interface: {got_eni!r}")

    # The late subnet failed on EC2's own refusal of a block outside the VPC.
    parsed = _HANDLER_REASON.match(failures[0][2] or "")
    assert parsed is not None, f"Bad's failure is not a handler message: {failures[0][2]!r}"
    got = (parsed["text"], parsed["svc"], parsed["http"], parsed["kind"])
    want = (f"The CIDR '{_OUTSIDE_CIDR}' is invalid.", "Ec2", "400", "InvalidRequest")
    assert got == want, f"Bad's failure: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
