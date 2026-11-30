"""deploy-cfn-fargate-service-later-failure-rollback-releases-task-enis."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-fargate-service-later-failure-rollback-releases-task-enis"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2", "ecs"]

_NET = "10.77.0.0/16"
_TASK_SUBNET = "10.77.8.0/24"
_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
# Created before the failure, so each must be rolled back.
_LOGICAL = ["Net", "Gw", "GwLink", "Routes", "DefaultRoute", "TaskNet", "TaskNetRoutes", "Fence",
            "Fleet", "Recipe", "Workers"]


def _template(token: str, fail_late: bool) -> str:
    """A public subnet running one Fargate task; ``fail_late`` adds a subnet clashing with it."""
    tagged = [{"Key": "sim2real", "Value": token}]
    body = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _NET, "Tags": tagged}},
        "Gw": {"Type": "AWS::EC2::InternetGateway", "Properties": {"Tags": tagged}},
        "GwLink": {"Type": "AWS::EC2::VPCGatewayAttachment", "Properties": {
            "VpcId": {"Ref": "Net"}, "InternetGatewayId": {"Ref": "Gw"}}},
        "Routes": {"Type": "AWS::EC2::RouteTable", "Properties": {
            "VpcId": {"Ref": "Net"}, "Tags": tagged}},
        "DefaultRoute": {"Type": "AWS::EC2::Route", "DependsOn": "GwLink", "Properties": {
            "RouteTableId": {"Ref": "Routes"}, "DestinationCidrBlock": "0.0.0.0/0",
            "GatewayId": {"Ref": "Gw"}}},
        "TaskNet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": _TASK_SUBNET,
            "AvailabilityZone": {"Ref": "Zone"}, "Tags": tagged}},
        "TaskNetRoutes": {"Type": "AWS::EC2::SubnetRouteTableAssociation", "Properties": {
            "SubnetId": {"Ref": "TaskNet"}, "RouteTableId": {"Ref": "Routes"}}},
        # Outbound HTTPS only: enough for the task to pull its image, nothing inbound.
        "Fence": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real fargate rollback", "VpcId": {"Ref": "Net"},
            "SecurityGroupEgress": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                     "CidrIp": "0.0.0.0/0"}],
            "Tags": tagged}},
        "Fleet": {"Type": "AWS::ECS::Cluster", "Properties": {"Tags": tagged}},
        "Recipe": {"Type": "AWS::ECS::TaskDefinition", "Properties": {
            "RequiresCompatibilities": ["FARGATE"], "NetworkMode": "awsvpc",
            "Cpu": "256", "Memory": "512", "Tags": tagged,
            "ContainerDefinitions": [{"Name": "idle", "Image": _IMAGE, "Essential": True,
                                      "Command": ["sleep", "1800"]}]}},
        "Workers": {"Type": "AWS::ECS::Service",
                    "DependsOn": ["DefaultRoute", "TaskNetRoutes"], "Properties": {
            "Cluster": {"Ref": "Fleet"}, "TaskDefinition": {"Ref": "Recipe"},
            "LaunchType": "FARGATE", "DesiredCount": 1, "Tags": tagged,
            # A task that cannot start fails the deployment instead of holding the stack.
            "DeploymentConfiguration": {
                "DeploymentCircuitBreaker": {"Enable": True, "Rollback": False}},
            "NetworkConfiguration": {"AwsvpcConfiguration": {
                "Subnets": [{"Ref": "TaskNet"}], "SecurityGroups": [{"Ref": "Fence"}],
                "AssignPublicIp": "ENABLED"}}}},
    }
    if fail_late:
        # Same block as TaskNet: EC2 refuses it, and only after the service is up.
        body["Clash"] = {"Type": "AWS::EC2::Subnet", "DependsOn": "Workers", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": _TASK_SUBNET,
            "AvailabilityZone": {"Ref": "Zone"}, "Tags": tagged}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Parameters": {"Zone": {"Type": "String"}}, "Resources": body})


def _until_settled(cfn, stack_id: str, budget_s: float = 840.0) -> dict:
    """Describe the stack until no *_IN_PROGRESS status remains; backs off from 2 s."""
    deadline = time.monotonic() + budget_s
    gap = 2.0
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack is still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(gap)
        gap = min(gap * 1.5, 15.0)


def _history(cfn, stack_id: str) -> list:
    """Every event of the stack, oldest first."""
    seen = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        seen.extend(page["StackEvents"])
    seen.reverse()
    return seen


def _remove_stack(cfn, ecs, stack_id: str) -> None:
    """Delete the stack, then the task definition revision it left INACTIVE; raises unless gone."""
    cfn.delete_stack(StackName=stack_id)
    final = _until_settled(cfn, stack_id)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise RuntimeError(f"stack delete ended {final['StackStatus']!r}: "
                           f"{final.get('StackStatusReason')!r}")
    revisions = sorted({e["PhysicalResourceId"] for e in _history(cfn, stack_id)
                        if e["ResourceType"] == "AWS::ECS::TaskDefinition"
                        and e["ResourceStatus"] == "CREATE_COMPLETE"})
    for arn in revisions:
        try:
            state = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]["status"]
        except ClientError as exc:
            # ECS answers an unknown revision with this message, not a not-found code.
            if exc.response["Error"].get("Message") == "Unable to describe task definition.":
                continue
            raise
        if state == "ACTIVE":
            ecs.deregister_task_definition(taskDefinition=arn)
        if state != "DELETE_IN_PROGRESS":
            failed = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
            if failed:
                raise RuntimeError(f"task definition delete failed: {failed!r}")


def _vpc_interfaces(ec2, vpc_id: str) -> list:
    """(interface id, subnet, groups, status) of every network interface in the VPC."""
    found = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]):
        found.extend((n["NetworkInterfaceId"], n["SubnetId"],
                      sorted(g["GroupId"] for g in n["Groups"]), n["Status"])
                     for n in page["NetworkInterfaces"])
    return sorted(found)


def _ec2_refusal(call, want: tuple, budget_s: float = 120.0) -> tuple:
    """(code, message) EC2 answers ``call`` with, polled until it equals ``want`` or time runs out."""
    deadline = time.monotonic() + budget_s
    gap = 2.0
    while True:
        try:
            got = ("<no error>", repr(call()))
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(gap)
        gap = min(gap * 1.5, 10.0)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A failure after a running Fargate service rolls the stack back to ROLLBACK_COMPLETE: the
    tasks stop, their interfaces are released, and the group, subnet and VPC are deleted."""
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no availability zone is available in the region"

    ids = {}
    for role, fail_late in (("good", False), ("bad", True)):
        name = ctx.unique_name(f"sim2real-xsvc-fgrb-{role}-")
        ids[role] = cfn.create_stack(
            StackName=name, TemplateBody=_template(name, fail_late),
            Parameters=[{"ParameterKey": "Zone", "ParameterValue": zones[0]}],
            Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
        ctx.on_cleanup(lambda sid=ids[role]: _remove_stack(cfn, ecs, sid))

    # Control: without the clash the service reaches its desired count, and its task runs on an
    # interface EC2 places in the stack's subnet behind the stack's group.
    good = _until_settled(cfn, ids["good"])
    assert good["StackStatus"] == "CREATE_COMPLETE", (
        f"control stack ended {good['StackStatus']!r}: {good.get('StackStatusReason')!r}")
    made = {r["LogicalResourceId"]: r["PhysicalResourceId"]
            for r in cfn.describe_stack_resources(StackName=ids["good"])["StackResources"]}
    svc = ecs.describe_services(cluster=made["Fleet"], services=[made["Workers"]])["services"]
    counts = [(s["desiredCount"], s["runningCount"]) for s in svc]
    assert counts == [(1, 1)], f"control service (desired, running): {counts!r}"
    arns = ecs.list_tasks(cluster=made["Fleet"], desiredStatus="RUNNING")["taskArns"]
    tasks = ecs.describe_tasks(cluster=made["Fleet"], tasks=arns)["tasks"] if arns else []
    task_enis = [d["value"] for t in tasks for a in t.get("attachments", [])
                 for d in a.get("details", []) if d["name"] == "networkInterfaceId"]
    assert len(task_enis) == 1, f"control: expected one task interface, got {len(task_enis)}"
    in_vpc = _vpc_interfaces(ec2, made["Net"])
    want_eni = [(task_enis[0], made["TaskNet"], [made["Fence"]], "in-use")]
    assert in_vpc == want_eni, f"control VPC interfaces: {in_vpc!r}, expected {want_eni!r}"
    cfn.delete_stack(StackName=ids["good"])

    # The clashing twin rolls back cleanly, and the clash is its only failure.
    bad = _until_settled(cfn, ids["bad"])
    events = _history(cfn, ids["bad"])
    failed = [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
              for e in events if e["ResourceStatus"].endswith("_FAILED")
              and e["LogicalResourceId"] != e["StackName"]]
    assert bad["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"stack ended {bad['StackStatus']!r} ({bad.get('StackStatusReason')!r}); "
        f"resource failures: {failed!r}")
    assert [f[:2] for f in failed] == [("Clash", "CREATE_FAILED")], (
        f"only Clash may fail, and only at create; failures were {failed!r}")
    built = {e["LogicalResourceId"]: e["PhysicalResourceId"] for e in events
             if e["ResourceStatus"] == "CREATE_COMPLETE" and e["LogicalResourceId"] in _LOGICAL}
    assert sorted(built) == sorted(_LOGICAL), (
        f"completed before the failure: {sorted(built)!r}, expected {sorted(_LOGICAL)!r}")
    final = {r["LogicalResourceId"]: r["ResourceStatus"]
             for r in cfn.describe_stack_resources(StackName=ids["bad"])["StackResources"]}
    want_final = {lid: "DELETE_COMPLETE" for lid in _LOGICAL + ["Clash"]}
    assert final == want_final, f"resource statuses after rollback: {final!r}"

    # EC2 holds nothing of the rolled-back network: no interface, group, subnet or VPC.
    vpc_id, subnet_id, group_id = built["Net"], built["TaskNet"], built["Fence"]
    left = _vpc_interfaces(ec2, vpc_id)
    assert left == [], f"{len(left)} interface(s) left in the rolled-back VPC: {left!r}"
    for call, want in (
            (lambda: ec2.describe_security_groups(GroupIds=[group_id]),
             ("InvalidGroup.NotFound", f"The security group '{group_id}' does not exist")),
            (lambda: ec2.describe_subnets(SubnetIds=[subnet_id]),
             ("InvalidSubnetID.NotFound", f"The subnet ID '{subnet_id}' does not exist")),
            (lambda: ec2.describe_vpcs(VpcIds=[vpc_id]),
             ("InvalidVpcID.NotFound", f"The vpc ID '{vpc_id}' does not exist"))):
        got = _ec2_refusal(call, want)
        assert got == want, f"after rollback EC2 answered {got!r}, expected {want!r}"
    _remove_stack(cfn, ecs, ids["good"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
