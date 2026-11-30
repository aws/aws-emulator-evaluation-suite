"""deploy-lambda-named-capacity-provider-vpc-config-change-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-lambda-named-capacity-provider-vpc-config-change-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_KV = [{"Key": "sim2real", "Value": CHECK}]


_INLINE_DOCUMENTS = {
    "AWSLambdaManagedEC2ResourceOperator": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances",
                    "ec2:CreateTags",
                    "ec2:AttachNetworkInterface"
                ],
                "Resource": [
                    {
                        "Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:instance/*"
                    },
                    {
                        "Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:network-interface/*"
                    },
                    {
                        "Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:volume/*"
                    }
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeAvailabilityZones",
                    "ec2:DescribeCapacityReservations",
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstanceTypeOfferings",
                    "ec2:DescribeInstanceTypes",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVpcEncryptionControls"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances",
                    "ec2:CreateNetworkInterface"
                ],
                "Resource": [
                    {
                        "Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:subnet/*"
                    },
                    {
                        "Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:security-group/*"
                    }
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances"
                ],
                "Resource": [
                    {
                        "Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:image/*"
                    }
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:Owner": "amazon"
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup"
                ],
                "Resource": {
                    "Fn::Sub": "arn:${AWS::Partition}:logs:*:*:log-group:*"
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogStream",
                    "logs:PutLogEvents"
                ],
                "Resource": {
                    "Fn::Sub": "arn:${AWS::Partition}:logs:*:*:log-group:*:log-stream:*"
                }
            }
        ]
    }
}


def _inline_policy(name: str) -> dict:
    """The statements of the AWS-managed policy `name`, as a template role's inline policy."""
    return {"PolicyName": name, "PolicyDocument": _INLINE_DOCUMENTS[name]}


def _body(name: str, group: str) -> str:
    """A provider with the fixed name ``name`` using security group ``group``."""
    return json.dumps({
        "Resources": {
            "Space": {"Type": "AWS::EC2::VPC",
                      "Properties": {"CidrBlock": "10.64.0.0/16", "Tags": _KV}},
            "Slice": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Space"}, "CidrBlock": "10.64.12.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": _KV}},
            "WallOne": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real named provider first group",
                "VpcId": {"Ref": "Space"}, "Tags": _KV}},
            "WallTwo": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real named provider second group",
                "VpcId": {"Ref": "Space"}, "Tags": _KV}},
            "Handler": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [_inline_policy("AWSLambdaManagedEC2ResourceOperator")],
                "Tags": _KV}},
            "Fleet": {"Type": "AWS::Lambda::CapacityProvider", "Properties": {
                "CapacityProviderName": name,
                "VpcConfig": {"SubnetIds": [{"Ref": "Slice"}],
                              "SecurityGroupIds": [{"Ref": group}]},
                "PermissionsConfig": {
                    "CapacityProviderOperatorRoleArn": {"Fn::GetAtt": ["Handler", "Arn"]}},
                "Tags": _KV}},
        },
        "Outputs": {
            "Arn": {"Value": {"Fn::GetAtt": ["Fleet", "Arn"]}},
            "WallOne": {"Value": {"Ref": "WallOne"}},
            "WallTwo": {"Value": {"Ref": "WallTwo"}},
        },
    })


def _done(cf, stack_id: str, budget_s: float = 900.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        st = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not st["StackStatus"].endswith("IN_PROGRESS"):
            return st
        assert time.monotonic() < deadline, f"stack is {st['StackStatus']!r} after {budget_s}s"
        time.sleep(2)


def _discard(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    end = _done(cf, stack_id)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _groups(lam, name: str) -> tuple:
    cp = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
    return cp["CapacityProviderArn"], cp["State"], cp["VpcConfig"]["SecurityGroupIds"]


def _ours(lam, arns: set) -> list:
    return sorted(p["CapacityProviderArn"]
                  for page in lam.get_paginator("list_capacity_providers").paginate()
                  for p in page["CapacityProviders"] if p["CapacityProviderArn"] in arns)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A VpcConfig change on a custom-named AWS::Lambda::CapacityProvider needs a replacement the
    fixed name forbids: the update fails and rolls back, leaving the provider on its first group.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-capacityprovider.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-xsvc-cpfix-")
    renamed = ctx.unique_name("sim2real-xsvc-cpfix-r-")

    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cpfix-st-"),
                               TemplateBody=_body(name, "WallOne"),
                               Capabilities=["CAPABILITY_IAM"], Tags=_KV)["StackId"]
    ctx.on_cleanup(lambda: _discard(cf, stack_id))
    st = _done(cf, stack_id)
    assert st["StackStatus"] == "CREATE_COMPLETE", f"create ended {st['StackStatus']!r}"
    out = {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}
    assert _groups(lam, name) == (out["Arn"], "Active", [out["WallOne"]]), (
        "the provider does not read Active on its first group after create")

    probe = "sim2real-fixed-name-move"
    cf.create_change_set(StackName=stack_id, ChangeSetName=probe, ChangeSetType="UPDATE",
                         TemplateBody=_body(name, "WallTwo"), Capabilities=["CAPABILITY_IAM"])
    deadline = time.monotonic() + 180
    while (cs := cf.describe_change_set(StackName=stack_id, ChangeSetName=probe))["Status"] in (
            "CREATE_PENDING", "CREATE_IN_PROGRESS"):
        assert time.monotonic() < deadline, f"change set is {cs['Status']!r} after 180s"
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    plan = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
            for c in cs["Changes"] if c["Type"] == "Resource"}
    assert sorted(plan) == ["Fleet"], f"the move plans changes to {sorted(plan)!r}"
    assert (plan["Fleet"]["Action"], plan["Fleet"]["Replacement"]) == ("Modify", "True"), (
        f"the move planned {plan['Fleet']['Action']!r} "
        f"with Replacement {plan['Fleet']['Replacement']!r}")
    cause = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
             for d in plan["Fleet"]["Details"] if d["Target"]["Attribute"] == "Properties"}
    assert cause == {"VpcConfig": "Always"}, f"RequiresRecreation per property {cause!r}"
    cf.delete_change_set(StackName=stack_id, ChangeSetName=probe)

    cf.update_stack(StackName=stack_id, TemplateBody=_body(name, "WallTwo"),
                    Capabilities=["CAPABILITY_IAM"])
    st = _done(cf, stack_id)
    assert st["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"moving a fixed-name provider ended {st['StackStatus']!r}")
    failed = sorted({(e["LogicalResourceId"], e["ResourceType"])
                     for page in cf.get_paginator("describe_stack_events").paginate(
                         StackName=stack_id)
                     for e in page["StackEvents"] if e["ResourceStatus"] == "UPDATE_FAILED"})
    assert failed == [("Fleet", "AWS::Lambda::CapacityProvider")], (
        f"resources that failed the update: {failed!r}")
    assert _groups(lam, name) == (out["Arn"], "Active", [out["WallOne"]]), (
        "the refused update changed the provider")
    assert _ours(lam, {out["Arn"]}) == [out["Arn"]], "the provider is no longer listed"

    cf.update_stack(StackName=stack_id, TemplateBody=_body(renamed, "WallTwo"),
                    Capabilities=["CAPABILITY_IAM"])
    st = _done(cf, stack_id)
    assert st["StackStatus"] == "UPDATE_COMPLETE", (
        f"the same move under a new name ended {st['StackStatus']!r}")
    out2 = {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}
    assert _groups(lam, renamed) == (out2["Arn"], "Active", [out["WallTwo"]]), (
        "the replacement provider does not read Active on the second group")
    assert _ours(lam, {out["Arn"], out2["Arn"]}) == [out2["Arn"]], (
        "the fixed-name provider was not removed by the replacement")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
