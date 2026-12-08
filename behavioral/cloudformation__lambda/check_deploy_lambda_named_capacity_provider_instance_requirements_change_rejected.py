"""deploy-lambda-named-capacity-provider-instance-requirements-change-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-named-capacity-provider-instance-requirements-change-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# The operator permissions the Lambda guide lists for a capacity provider's operator role.
_OPERATOR_STATEMENTS = [
    {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
     "Resource": [{"Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:" + kind + "/*"}
                  for kind in ("instance", "network-interface", "volume")],
     "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
    {"Effect": "Allow", "Resource": "*", "Action": [
        "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations", "ec2:DescribeInstances",
        "ec2:DescribeInstanceStatus", "ec2:DescribeInstanceTypeOfferings",
        "ec2:DescribeInstanceTypes", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
        "ec2:DescribeVpcEncryptionControls"]},
    {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
     "Resource": [{"Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:" + kind + "/*"}
                  for kind in ("subnet", "security-group")]},
    {"Effect": "Allow", "Action": ["ec2:RunInstances"],
     "Resource": [{"Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:image/*"}],
     "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
]


def _template() -> str:
    """A private network, an operator role and one provider whose name and CPU family are inputs."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Arch": {"Type": "String", "AllowedValues": ["x86_64", "arm64"]},
                       "Label": {"Type": "String"}},
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC",
                    "Properties": {"CidrBlock": "10.84.0.0/16", "Tags": tag}},
            "Zone": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.84.2.0/24", "Tags": tag,
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "Fence": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "VpcId": {"Ref": "Net"}, "GroupDescription": "sim2real named provider", "Tags": tag}},
            "Operator": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "operate", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": _OPERATOR_STATEMENTS}}],
                "Tags": tag}},
            "Named": {"Type": "AWS::Lambda::CapacityProvider", "Properties": {
                "CapacityProviderName": {"Ref": "Label"},
                "VpcConfig": {"SubnetIds": [{"Ref": "Zone"}], "SecurityGroupIds": [{"Ref": "Fence"}]},
                "PermissionsConfig": {
                    "CapacityProviderOperatorRoleArn": {"Fn::GetAtt": ["Operator", "Arn"]}},
                "InstanceRequirements": {"Architectures": [{"Ref": "Arch"}]},
                "Tags": tag}},
        },
    })


def _settled(cf, stack_id: str, budget_s: float = 600.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    end = _settled(cf, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _provider_id(cf, stack_id: str) -> str:
    return cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Named")[
        "StackResourceDetail"]["PhysicalResourceId"]


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _inputs(arch: str, label: str) -> list:
    return [{"ParameterKey": "Arch", "ParameterValue": arch},
            {"ParameterKey": "Label", "ParameterValue": label}]


def _arch(lam, name: str) -> tuple:
    cp = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
    return cp["CapacityProviderArn"], cp["State"], cp["InstanceRequirements"]["Architectures"]


def _planned(cf, stack_id: str, plan: str, params: list, budget_s: float = 180.0) -> list:
    """The resource changes CloudFormation plans for ``params``, once the change set is ready."""
    cf.create_change_set(StackName=stack_id, ChangeSetName=plan, ChangeSetType="UPDATE",
                         UsePreviousTemplate=True, Parameters=params,
                         Capabilities=["CAPABILITY_IAM"])
    deadline = time.monotonic() + budget_s
    while True:
        desc = cf.describe_change_set(StackName=stack_id, ChangeSetName=plan)
        if desc["Status"] == "CREATE_COMPLETE":
            break
        if desc["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            raise AssertionError(f"the change set ended {desc['Status']!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the change set still {desc['Status']!r} after {budget_s}s")
        time.sleep(2)
    changes = list(desc["Changes"])
    while desc.get("NextToken"):
        desc = cf.describe_change_set(StackName=stack_id, ChangeSetName=plan,
                                      NextToken=desc["NextToken"])
        changes.extend(desc["Changes"])
    return [c["ResourceChange"] for c in changes]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A provider with a custom name cannot be replaced: an InstanceRequirements change is planned
    as a replacement of that provider alone, and executing it rolls the stack back and leaves the
    provider x86_64; the same change with a new name then replaces it.
    """
    cf, lam = ctx.client("cloudformation"), ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-cpnm-")
    label = ctx.unique_name("sim2real-cpnm-a-")
    stack_id = cf.create_stack(StackName=stack, TemplateBody=_template(),
                               Parameters=_inputs("x86_64", label), Capabilities=["CAPABILITY_IAM"],
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cf, stack_id))
    status = _settled(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    assert _provider_id(cf, stack_id) == label, "the provider does not carry its custom name"
    arn, state, arch = _arch(lam, label)
    assert (state, arch) == ("Active", ["x86_64"]), f"the provider reads {state!r} {arch!r}"

    plan = "sim2real-arm64-same-name"
    planned = _planned(cf, stack_id, plan, _inputs("arm64", label))
    summary = [(rc["LogicalResourceId"], rc["Action"], rc["Replacement"]) for rc in planned]
    assert summary == [("Named", "Modify", "True")], f"the change set plans {summary!r}"
    recreate = {d["Target"]["Name"]: d["Target"]["RequiresRecreation"]
                for d in planned[0]["Details"] if d["Target"]["Attribute"] == "Properties"}
    assert recreate == {"InstanceRequirements": "Always"}, (
        f"recreation planned per property {recreate!r}")

    cf.execute_change_set(StackName=stack_id, ChangeSetName=plan)
    status = _settled(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"the update needing replacement ended {status!r}"
    failed = sorted({(e["LogicalResourceId"], e["ResourceType"])
                     for page in cf.get_paginator("describe_stack_events").paginate(
                         StackName=stack_id) for e in page["StackEvents"]
                     if e["ResourceStatus"] == "UPDATE_FAILED"})
    assert failed == [("Named", "AWS::Lambda::CapacityProvider")], f"failed resources {failed!r}"
    assert _arch(lam, label) == (arn, "Active", ["x86_64"]), (
        f"after the rollback the provider reads {_arch(lam, label)[1:]!r}")

    renamed = ctx.unique_name("sim2real-cpnm-b-")
    cf.update_stack(StackName=stack_id, UsePreviousTemplate=True,
                    Parameters=_inputs("arm64", renamed), Capabilities=["CAPABILITY_IAM"])
    status = _settled(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"the renamed replacement ended {status!r}"
    new_arn, state, arch = _arch(lam, renamed)
    assert (state, arch) == ("Active", ["arm64"]), f"the replacement reads {state!r} {arch!r}"
    assert new_arn != arn, "the renamed provider kept the old ARN"
    got = _refusal(lambda: lam.get_capacity_provider(CapacityProviderName=label))
    code, msg = got
    assert code == "ResourceNotFoundException", f"a read of the old name answered {code!r}"
    assert msg.startswith("Capacity provider not found: ") and msg.endswith(
        ". Check that the ARN is correct and the capacity provider exists in this Region."), (
        f"not-found message {msg!r}")
    assert msg.split(" ")[4].endswith(f":capacity-provider:{label}."), (
        "the not-found message does not name the old provider")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
