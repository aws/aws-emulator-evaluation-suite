"""deploy-lambda-capacity-provider-vpc-config-change-replaces-the-provider."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-capacity-provider-vpc-config-change-replaces-the-provider"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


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


def _template(group: str) -> str:
    """A provider without a fixed name in a private VPC, attached to security group ``group``."""
    return json.dumps({
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC",
                    "Properties": {"CidrBlock": "10.71.0.0/16", "Tags": _LABEL}},
            "Lane": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.71.4.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": _LABEL}},
            "GuardA": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real capacity provider group a",
                "VpcId": {"Ref": "Net"}, "Tags": _LABEL}},
            "GuardB": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real capacity provider group b",
                "VpcId": {"Ref": "Net"}, "Tags": _LABEL}},
            "Operator": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [_inline_policy("AWSLambdaManagedEC2ResourceOperator")],
                "Tags": _LABEL}},
            "Pool": {"Type": "AWS::Lambda::CapacityProvider", "Properties": {
                "VpcConfig": {"SubnetIds": [{"Ref": "Lane"}],
                              "SecurityGroupIds": [{"Ref": group}]},
                "PermissionsConfig": {
                    "CapacityProviderOperatorRoleArn": {"Fn::GetAtt": ["Operator", "Arn"]}},
                "Tags": _LABEL}},
        },
        "Outputs": {
            "PoolName": {"Value": {"Ref": "Pool"}},
            "PoolArn": {"Value": {"Fn::GetAtt": ["Pool", "Arn"]}},
            "Lane": {"Value": {"Ref": "Lane"}},
            "GuardA": {"Value": {"Ref": "GuardA"}},
            "GuardB": {"Value": {"Ref": "GuardB"}},
        },
    })


def _at_rest(cf, stack_id: str, budget_s: float = 900.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        st = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not st["StackStatus"].endswith("IN_PROGRESS"):
            return st
        assert time.monotonic() < deadline, f"stack is {st['StackStatus']!r} after {budget_s}s"
        time.sleep(2)


def _delete_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    status = _at_rest(cf, stack_id)["StackStatus"]
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` fails with; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to fail, it returned {got!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """VpcConfig of AWS::Lambda::CapacityProvider is create-only: moving it to another security
    group creates a new provider with that group and removes the old provider.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-capacityprovider.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cpvpc-"),
                               TemplateBody=_template("GuardA"),
                               Capabilities=["CAPABILITY_IAM"], Tags=_LABEL)["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cf, stack_id))
    first = _at_rest(cf, stack_id)
    assert first["StackStatus"] == "CREATE_COMPLETE", f"create ended {first['StackStatus']!r}"
    out = _outputs(first)
    old = lam.get_capacity_provider(CapacityProviderName=out["PoolName"])["CapacityProvider"]
    assert (old["CapacityProviderArn"], old["State"], old["VpcConfig"]["SecurityGroupIds"]) == (
        out["PoolArn"], "Active", [out["GuardA"]]), (
        f"the provider reads state {old['State']!r} with "
        f"{len(old['VpcConfig']['SecurityGroupIds'])} group(s)")

    plan = "sim2real-move-group"
    cf.create_change_set(StackName=stack_id, ChangeSetName=plan, ChangeSetType="UPDATE",
                         TemplateBody=_template("GuardB"), Capabilities=["CAPABILITY_IAM"])
    deadline = time.monotonic() + 180
    while (cs := cf.describe_change_set(StackName=stack_id, ChangeSetName=plan))["Status"] in (
            "CREATE_PENDING", "CREATE_IN_PROGRESS"):
        assert time.monotonic() < deadline, f"change set is {cs['Status']!r} after 180s"
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    planned = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cs["Changes"] if c["Type"] == "Resource"}
    assert sorted(planned) == ["Pool"], f"the move plans changes to {sorted(planned)!r}"
    assert (planned["Pool"]["Action"], planned["Pool"]["Replacement"]) == ("Modify", "True"), (
        f"moving the group planned {planned['Pool']['Action']!r} "
        f"with Replacement {planned['Pool']['Replacement']!r}")
    recreate = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
                for d in planned["Pool"]["Details"] if d["Target"]["Attribute"] == "Properties"}
    assert recreate == {"VpcConfig": "Always"}, f"RequiresRecreation per property {recreate!r}"

    cf.execute_change_set(StackName=stack_id, ChangeSetName=plan)
    second = _at_rest(cf, stack_id)
    assert second["StackStatus"] == "UPDATE_COMPLETE", f"update ended {second['StackStatus']!r}"
    out2 = _outputs(second)
    assert out2["PoolName"] != out["PoolName"], "the provider kept its name across a replacement"

    new = lam.get_capacity_provider(CapacityProviderName=out2["PoolName"])["CapacityProvider"]
    assert (new["CapacityProviderArn"], new["State"], new["VpcConfig"]["SubnetIds"],
            new["VpcConfig"]["SecurityGroupIds"]) == (
        out2["PoolArn"], "Active", [out["Lane"]], [out["GuardB"]]), (
        f"the replacement reads state {new['State']!r}; groups match the second: "
        f"{new['VpcConfig']['SecurityGroupIds'] == [out['GuardB']]!r}")
    gone = _refusal(lambda: lam.get_capacity_provider(CapacityProviderName=out["PoolName"]))
    code, text = gone
    assert code == "ResourceNotFoundException", (
        f"the old provider read gave {gone[0]!r}")
    assert text.startswith("Capacity provider not found: arn:") and text.endswith(
        f":{out['PoolName']}. Check that the ARN is correct and the capacity provider "
        "exists in this Region."), (
        "the not-found message does not name the removed resource")
    listed = [p["CapacityProviderArn"]
              for page in lam.get_paginator("list_capacity_providers").paginate()
              for p in page["CapacityProviders"]
              if p["CapacityProviderArn"] in (out["PoolArn"], out2["PoolArn"])]
    assert listed == [out2["PoolArn"]], f"{len(listed)} of the two providers are still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
