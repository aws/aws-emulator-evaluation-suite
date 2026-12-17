"""notebook-instance-direct-internet-disabled-without-subnet-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notebook-instance-direct-internet-disabled-without-subnet-rejected"
GROUP = "cross-service"
SERVICES = ["ec2", "sagemaker"]

_MARK = {"Key": "sim2real", "Value": CHECK}

_SAGEMAKER_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

# Interface management a notebook instance attached to a customer subnet relies on.
_ENI_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ec2:CreateNetworkInterface",
                "ec2:CreateNetworkInterfacePermission",
                "ec2:DeleteNetworkInterface",
                "ec2:DeleteNetworkInterfacePermission",
                "ec2:DescribeNetworkInterfaces",
                "ec2:DescribeVpcs",
                "ec2:DescribeSubnets",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeDhcpOptions",
            ],
            "Resource": "*",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, ok, budget_s: float, label: str):
    """Read until ``ok`` accepts the value; a timeout raises with the value last seen."""
    stop_at = time.monotonic() + budget_s
    gap = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop_at:
            raise AssertionError(f"{label}: still {value!r} after {budget_s:.0f}s")
        time.sleep(gap)
        gap = min(gap * 2, 20.0)


def _within(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 240.0))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _phase(sm, name: str) -> str:
    """The instance's status, or "missing" only on the not-found answer for an unknown name."""
    try:
        return sm.describe_notebook_instance(NotebookInstanceName=name)["NotebookInstanceStatus"]
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationException" and err.get("Message") == "RecordNotFound":
            return "missing"
        raise


def _assert_absent(sm, name: str, when: str) -> None:
    code, message = _refusal(lambda: sm.describe_notebook_instance(NotebookInstanceName=name))
    assert code == "ValidationException", f"describing the notebook instance {when} gave {code!r}"
    assert message == "RecordNotFound", f"describing the notebook instance {when} gave message {message!r}"


def _retire(sm, name: str) -> None:
    """Stop the notebook instance if it runs, then delete it and wait until it no longer describes."""
    phase = _wait_for(lambda: _phase(sm, name), lambda p: p in ("InService", "Stopped", "Failed", "missing"),
                      900, f"{name} settling")
    if phase == "InService":
        sm.stop_notebook_instance(NotebookInstanceName=name)
        phase = _wait_for(lambda: _phase(sm, name), lambda p: p in ("Stopped", "Failed", "missing"),
                          900, f"{name} stopping")
    if phase != "missing":
        sm.delete_notebook_instance(NotebookInstanceName=name)
        _wait_for(lambda: _phase(sm, name), lambda p: p == "missing", 900, f"{name} deleting")


def _interfaces_in(ec2, subnet_id: str) -> list:
    return [
        eni["NetworkInterfaceId"]
        for page in ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )
        for eni in page["NetworkInterfaces"]
    ]


def _execution_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-nbdia-role-")[:64]
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_SAGEMAKER_TRUST), Tags=[_MARK]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"CreateRole returned an ARN not naming the role in this account: {arn!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName="eni-access", PolicyDocument=json.dumps(_ENI_POLICY))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="eni-access"), "NoSuchEntity")
    )
    iam.get_waiter("role_exists").wait(RoleName=role, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    return arn


def _send(sm, request: dict):
    """CreateNotebookInstance; a fresh role's propagation answer is retried a bounded number of times."""
    for attempt in range(8):
        try:
            return sm.create_notebook_instance(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "assum" not in err.get("Message", "") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable: the loop returns or raises")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateNotebookInstance with DirectInternetAccess Disabled and no SubnetId is refused and creates
    nothing; the same request naming a subnet and group of the caller's VPC is accepted, and
    the instance's interface then sits in that subnet until the instance is deleted."""
    ec2 = ctx.client("ec2")
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")

    def marked(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [_MARK, {"Key": "Name", "Value": ctx.unique_name("sim2real-nbdia-")}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.94.0.0/16", TagSpecifications=marked("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no available availability zone in {ctx.region}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.94.4.0/24", AvailabilityZone=zones[0], TagSpecifications=marked("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}"
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-nbdia-sg-"),
        Description="sim2real notebook placement group",
        VpcId=vpc_id,
        TagSpecifications=marked("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"CreateSecurityGroup returned GroupId {group_id!r}"
    role_arn = _execution_role(ctx, iam)
    # Runs after the instance's delete, so the group, subnet and VPC are free before they are deleted.
    ctx.on_cleanup(
        lambda: _wait_for(lambda: _interfaces_in(ec2, subnet_id), lambda ids: ids == [], 600,
                          "interfaces still in the subnet before its delete")
    )

    name = ctx.unique_name("sim2real-nbdia-")[:63].rstrip("-")
    base = {
        "NotebookInstanceName": name,
        "InstanceType": "ml.t3.medium",
        "RoleArn": role_arn,
        "DirectInternetAccess": "Disabled",
        "Tags": [_MARK],
    }
    try:
        accepted = _send(sm, base)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        ctx.on_cleanup(lambda: _retire(sm, name))
        raise AssertionError(f"DirectInternetAccess Disabled without a subnet was accepted: {accepted!r}")
    assert code == "ValidationException", f"the subnet-less request was refused with {code!r}"
    assert message == "Subnet id and security groups are required when Internet access is not enabled", (
        f"the subnet-less request was refused with message {message!r}"
    )
    _assert_absent(sm, name, "after the refusal")
    listed = [
        n["NotebookInstanceName"]
        for page in sm.get_paginator("list_notebook_instances").paginate(NameContains=name)
        for n in page["NotebookInstances"]
    ]
    assert listed == [], f"ListNotebookInstances shows {len(listed)} instance(s) under the refused name"

    _send(sm, {**base, "SubnetId": subnet_id, "SecurityGroupIds": [group_id]})
    ctx.on_cleanup(lambda: _retire(sm, name))
    _wait_for(lambda: _phase(sm, name), lambda p: p == "InService",
                      _within(ctx, 900), f"{name} provisioning")
    shown = sm.describe_notebook_instance(NotebookInstanceName=name)
    assert shown["DirectInternetAccess"] == "Disabled", (
        f"DirectInternetAccess reads {shown.get('DirectInternetAccess')!r}, expected 'Disabled'"
    )
    eni_id = shown["NetworkInterfaceId"]
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"NetworkInterfaceId reads {eni_id!r}"
    in_subnet = _interfaces_in(ec2, subnet_id)
    assert in_subnet == [eni_id], (
        f"the subnet holds {len(in_subnet)} interface(s), expected only the notebook instance's"
    )

    _retire(sm, name)
    _assert_absent(sm, name, "after its delete")
    _wait_for(lambda: _interfaces_in(ec2, subnet_id), lambda ids: ids == [], _within(ctx, 600),
              "interfaces still in the subnet after the delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
