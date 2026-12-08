"""deploy-lambda-capacity-provider-permissions-config-change-replaces-the-provider."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-capacity-provider-permissions-config-change-replaces-the-provider"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG_SET = [{"Key": "sim2real", "Value": CHECK}]


def _arns(*tails: str) -> list:
    return [{"Fn::Sub": "arn:${AWS::Partition}:" + t} for t in tails]


def _operator_grants() -> dict:
    """The permissions a capacity provider's operator role uses to run its managed instances."""
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
         "Resource": _arns("ec2:*:*:instance/*", "ec2:*:*:network-interface/*",
                           "ec2:*:*:volume/*"),
         "Condition": {"StringEquals": {
             "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
            "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
            "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
            "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
            "ec2:DescribeVpcEncryptionControls"]},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": _arns("ec2:*:*:subnet/*", "ec2:*:*:security-group/*")},
        {"Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": _arns("ec2:*:*:image/*"),
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup"],
         "Resource": _arns("logs:*:*:log-group:*")},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": _arns("logs:*:*:log-group:*:log-stream:*")},
    ]}


def _operator(n: int) -> dict:
    return {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]},
        "Policies": [{"PolicyName": f"operator-{n}", "PolicyDocument": _operator_grants()}],
        "Tags": _TAG_SET}}


def _stack_doc(operator: str) -> str:
    """A private subnet, two operator roles and a provider run by the role ``operator``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC",
                    "Properties": {"CidrBlock": "10.83.0.0/16", "Tags": _TAG_SET}},
            "Private": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.83.16.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": _TAG_SET}},
            "Fence": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real provider operator swap", "VpcId": {"Ref": "Vpc"},
                "Tags": _TAG_SET}},
            "OperatorOne": _operator(1),
            "OperatorTwo": _operator(2),
            "Fleet": {"Type": "AWS::Lambda::CapacityProvider", "Properties": {
                "VpcConfig": {"SubnetIds": [{"Ref": "Private"}],
                              "SecurityGroupIds": [{"Ref": "Fence"}]},
                "PermissionsConfig": {
                    "CapacityProviderOperatorRoleArn": {"Fn::GetAtt": [operator, "Arn"]}},
                "Tags": _TAG_SET}},
        },
        "Outputs": {
            "FleetName": {"Value": {"Ref": "Fleet"}},
            "FleetArn": {"Value": {"Fn::GetAtt": ["Fleet", "Arn"]}},
            "OneArn": {"Value": {"Fn::GetAtt": ["OperatorOne", "Arn"]}},
            "TwoArn": {"Value": {"Fn::GetAtt": ["OperatorTwo", "Arn"]}},
        },
    })


def _steady(cfn, stack_id: str, cap_s: float = 900.0) -> dict:
    """The stack once no operation is in progress."""
    stop = time.monotonic() + cap_s
    while True:
        st = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not st["StackStatus"].endswith("_IN_PROGRESS"):
            return st
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {st['StackStatus']!r} after {cap_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _steady(cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _outs(st: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}


def _change_plan(cfn, stack_id: str, name: str) -> dict:
    stop = time.monotonic() + 180.0
    while True:
        cs = cfn.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > stop:
            raise AssertionError(f"change set still {cs['Status']!r} after 180s")
        time.sleep(2)


def _not_found(fn) -> tuple:
    """(code, message) of the refusal; an answer fails the check."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the read was expected to fail and returned {res!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """PermissionsConfig of AWS::Lambda::CapacityProvider is create-only: pointing it at another
    operator role plans a replacement and yields a new provider run by that role, the old one gone.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-capacityprovider.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cpperm-"),
                                TemplateBody=_stack_doc("OperatorOne"),
                                Capabilities=["CAPABILITY_IAM"], Tags=_TAG_SET)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    first = _steady(cfn, stack_id)
    assert first["StackStatus"] == "CREATE_COMPLETE", f"create ended {first['StackStatus']!r}"
    before = _outs(first)
    old = lam.get_capacity_provider(CapacityProviderName=before["FleetName"])["CapacityProvider"]
    assert old["State"] == "Active", f"the first provider reads {old['State']!r}"
    assert old["PermissionsConfig"]["CapacityProviderOperatorRoleArn"] == before["OneArn"], (
        "the first provider is not run by the first operator role")

    plan = "sim2real-swap-operator"
    cfn.create_change_set(StackName=stack_id, ChangeSetName=plan, ChangeSetType="UPDATE",
                          TemplateBody=_stack_doc("OperatorTwo"), Capabilities=["CAPABILITY_IAM"])
    cs = _change_plan(cfn, stack_id, plan)
    assert cs["Status"] == "CREATE_COMPLETE", f"the swap plan ended {cs['Status']!r}"
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cs["Changes"] if c["Type"] == "Resource"}
    assert list(changes) == ["Fleet"], f"the swap changes {sorted(changes)!r}, expected ['Fleet']"
    fleet = changes["Fleet"]
    assert (fleet["Action"], fleet["Replacement"]) == ("Modify", "True"), (
        f"the swap plans {fleet['Action']!r} with Replacement {fleet['Replacement']!r}")
    props = sorted({(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                    for d in fleet["Details"] if d["Target"]["Attribute"] == "Properties"})
    assert props == [("PermissionsConfig", "Always")], f"property recreation {props!r}"

    cfn.execute_change_set(StackName=stack_id, ChangeSetName=plan)
    second = _steady(cfn, stack_id)
    assert second["StackStatus"] == "UPDATE_COMPLETE", f"update ended {second['StackStatus']!r}"
    after = _outs(second)
    assert after["FleetName"] != before["FleetName"], "the provider kept its physical name"
    new = lam.get_capacity_provider(CapacityProviderName=after["FleetName"])["CapacityProvider"]
    assert (new["CapacityProviderArn"], new["State"]) == (after["FleetArn"], "Active"), (
        f"the replacement reads {new['State']!r}; ARN matches GetAtt: "
        f"{new['CapacityProviderArn'] == after['FleetArn']!r}")
    assert new["PermissionsConfig"]["CapacityProviderOperatorRoleArn"] == after["TwoArn"], (
        "the replacement is not run by the second operator role")

    code, msg = _not_found(lambda: lam.get_capacity_provider(
        CapacityProviderName=before["FleetName"]))
    assert code == "ResourceNotFoundException" and msg.startswith(
        "Capacity provider not found: arn:") and msg.endswith(
        f":capacity-provider:{before['FleetName']}. Check that the ARN is correct and the "
        "capacity provider exists in this Region."), (
        f"reading the replaced provider answered {code!r}: {msg!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
