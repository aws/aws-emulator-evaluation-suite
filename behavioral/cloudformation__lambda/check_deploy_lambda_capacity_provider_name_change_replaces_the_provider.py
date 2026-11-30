"""deploy-lambda-capacity-provider-name-change-replaces-the-provider."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-capacity-provider-name-change-replaces-the-provider"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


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


def _doc(provider: str) -> str:
    """One provider named ``provider`` on a private subnet and security group of the stack."""
    return json.dumps({
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC",
                    "Properties": {"CidrBlock": "10.83.0.0/16", "Tags": _TAGS}},
            "Sub": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.83.9.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": _TAGS}},
            "Fence": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real renamed capacity provider",
                "VpcId": {"Ref": "Vpc"}, "Tags": _TAGS}},
            "OpsRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [_inline_policy("AWSLambdaManagedEC2ResourceOperator")],
                "Tags": _TAGS}},
            "Capacity": {"Type": "AWS::Lambda::CapacityProvider", "Properties": {
                "CapacityProviderName": provider,
                "VpcConfig": {"SubnetIds": [{"Ref": "Sub"}], "SecurityGroupIds": [{"Ref": "Fence"}]},
                "PermissionsConfig": {
                    "CapacityProviderOperatorRoleArn": {"Fn::GetAtt": ["OpsRole", "Arn"]}},
                "Tags": _TAGS}},
        },
        "Outputs": {
            "Name": {"Value": {"Ref": "Capacity"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Capacity", "Arn"]}},
            "Sub": {"Value": {"Ref": "Sub"}},
            "Fence": {"Value": {"Ref": "Fence"}},
        },
    })


def _finished(cf, stack_id: str, budget_s: float = 900.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        st = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not st["StackStatus"].endswith("IN_PROGRESS"):
            return st
        assert time.monotonic() < deadline, f"stack is {st['StackStatus']!r} after {budget_s}s"
        time.sleep(2)


def _remove(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    end = _finished(cf, stack_id)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _err(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should fail, it returned {got!r}")


def _read(lam, name: str) -> tuple:
    cp = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
    return (cp["CapacityProviderArn"], cp["State"], cp["VpcConfig"]["SubnetIds"],
            cp["VpcConfig"]["SecurityGroupIds"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """CapacityProviderName of AWS::Lambda::CapacityProvider is create-only: renaming it creates a
    provider under the new name on the same network and deletes the one under the old name.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-capacityprovider.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    before = ctx.unique_name("sim2real-xsvc-cpren-a-")
    after = ctx.unique_name("sim2real-xsvc-cpren-b-")

    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cpren-"),
                               TemplateBody=_doc(before), Capabilities=["CAPABILITY_IAM"],
                               Tags=_TAGS)["StackId"]
    ctx.on_cleanup(lambda: _remove(cf, stack_id))
    st = _finished(cf, stack_id)
    assert st["StackStatus"] == "CREATE_COMPLETE", f"create ended {st['StackStatus']!r}"
    out = {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}
    assert out["Name"] == before, "Ref of the provider is not its templated name"
    first = _read(lam, before)
    assert first == (out["Arn"], "Active", [out["Sub"]], [out["Fence"]]), (
        f"the first provider reads state {first[1]!r}")

    cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-rename", ChangeSetType="UPDATE",
                         TemplateBody=_doc(after), Capabilities=["CAPABILITY_IAM"])
    limit = time.monotonic() + 180
    while True:
        cs = cf.describe_change_set(StackName=stack_id, ChangeSetName="sim2real-rename")
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        assert time.monotonic() < limit, f"change set is {cs['Status']!r} after 180s"
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    rcs = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
           for c in cs["Changes"] if c["Type"] == "Resource"}
    assert sorted(rcs) == ["Capacity"], f"the rename plans changes to {sorted(rcs)!r}"
    assert (rcs["Capacity"]["Action"], rcs["Capacity"]["Replacement"]) == ("Modify", "True"), (
        f"the rename planned {rcs['Capacity']['Action']!r} "
        f"with Replacement {rcs['Capacity']['Replacement']!r}")
    why = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
           for d in rcs["Capacity"]["Details"] if d["Target"]["Attribute"] == "Properties"}
    assert why == {"CapacityProviderName": "Always"}, f"RequiresRecreation per property {why!r}"

    cf.execute_change_set(StackName=stack_id, ChangeSetName="sim2real-rename")
    st = _finished(cf, stack_id)
    assert st["StackStatus"] == "UPDATE_COMPLETE", f"rename ended {st['StackStatus']!r}"
    out2 = {o["OutputKey"]: o["OutputValue"] for o in st["Outputs"]}
    assert out2["Name"] == after, "Ref after the rename is not the new name"
    assert out2["Arn"] == out["Arn"].rsplit(":", 1)[0] + f":{after}", (
        "the new provider's ARN does not end in its new name")
    second = _read(lam, after)
    assert second == (out2["Arn"], "Active", [out["Sub"]], [out["Fence"]]), (
        f"the renamed provider reads state {second[1]!r}")

    gone = _err(lambda: lam.get_capacity_provider(CapacityProviderName=before))
    code, text = gone
    assert code == "ResourceNotFoundException", (
        f"reading the old name gave {gone[0]!r}")
    assert text.startswith("Capacity provider not found: arn:") and text.endswith(
        f":{before}. Check that the ARN is correct and the capacity provider "
        "exists in this Region."), (
        "the not-found message does not name the removed resource")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
