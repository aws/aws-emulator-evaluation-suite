"""deploy-lambda-capacity-provider-operator-role-change-replaces-while-tag-change-does-not."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-capacity-provider-operator-role-change-replaces-while-tag-change-does-not"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# Statements of the operator policy Lambda Managed Instances documents, held inline on each role.
_OPERATOR_STATEMENTS = json.loads("""[
 {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
  "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
               "arn:aws:ec2:*:*:volume/*"],
  "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
 {"Effect": "Allow", "Action": ["ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
  "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeInstanceTypeOfferings",
  "ec2:DescribeInstanceTypes", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
  "ec2:DescribeVpcEncryptionControls"], "Resource": "*"},
 {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
  "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"]},
 {"Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": ["arn:aws:ec2:*:*:image/*"],
  "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
 {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": "arn:aws:logs:*:*:log-group:*"},
 {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
  "Resource": "arn:aws:logs:*:*:log-group:*:log-stream:*"}
]""")


def _operator_role() -> dict:
    """A role Lambda may assume to run the provider's instances."""
    return {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]},
        "Policies": [{"PolicyName": "operate-instances", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": _OPERATOR_STATEMENTS}}],
        "Tags": [{"Key": "sim2real", "Value": CHECK}]}}


def _template(operator: str, stage: str) -> str:
    """A private VPC, two operator roles and an unnamed provider run by role ``operator``."""
    mark = [{"Key": "sim2real", "Value": CHECK}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC",
                    "Properties": {"CidrBlock": "10.88.0.0/16", "Tags": mark}},
            "Private": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.88.16.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": mark}},
            "Fence": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real provider instances", "VpcId": {"Ref": "Vpc"},
                "Tags": mark}},
            "OperatorOne": _operator_role(),
            "OperatorTwo": _operator_role(),
            "Fleet": {"Type": "AWS::Lambda::CapacityProvider", "Properties": {
                "VpcConfig": {"SubnetIds": [{"Ref": "Private"}],
                              "SecurityGroupIds": [{"Ref": "Fence"}]},
                "PermissionsConfig": {
                    "CapacityProviderOperatorRoleArn": {"Fn::GetAtt": [operator, "Arn"]}},
                "Tags": mark + [{"Key": "stage", "Value": stage}]}},
        },
        "Outputs": {
            "FleetName": {"Value": {"Ref": "Fleet"}},
            "FleetArn": {"Value": {"Fn::GetAtt": ["Fleet", "Arn"]}},
            "OneArn": {"Value": {"Fn::GetAtt": ["OperatorOne", "Arn"]}},
            "TwoArn": {"Value": {"Fn::GetAtt": ["OperatorTwo", "Arn"]}},
        },
    })


def _idle(cf, stack_id: str, budget_s: float = 900.0) -> dict:
    """The stack after it leaves every _IN_PROGRESS status."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _purge(cf, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; another end state raises."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    end = _idle(cf, stack_id)["StackStatus"]
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended {end!r}")


def _proposal(cf, stack_id: str, name: str, body: str) -> dict:
    """An UPDATE change set for ``body`` once it is CREATE_COMPLETE."""
    cf.create_change_set(StackName=stack_id, ChangeSetName=name, ChangeSetType="UPDATE",
                         TemplateBody=body, Capabilities=["CAPABILITY_IAM"],
                         Tags=[{"Key": "sim2real", "Value": CHECK}])
    deadline = time.monotonic() + 240
    while True:
        cs = cf.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set {name} still {cs['Status']!r} after 240s")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {name} ended {cs['Status']!r}"
    return cs


def _fleet_change(cs: dict) -> tuple:
    """(logical ids changed, Fleet's action, Fleet's Replacement, recreation per property)."""
    changed = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in cs["Changes"] if c["Type"] == "Resource"}
    fleet = changed.get("Fleet", {})
    recreation = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
                  for d in fleet.get("Details", []) if d["Target"]["Attribute"] == "Properties"}
    return sorted(changed), fleet.get("Action"), fleet.get("Replacement"), recreation


def _gone(lam, name: str, budget_s: float = 300.0) -> tuple:
    """(code, message) once reading provider ``name`` is refused; reads while it deletes wait."""
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        try:
            found = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if found["State"] != "Deleting" or time.monotonic() > deadline:
            raise AssertionError(f"expected the provider to be gone, it reads {found['State']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _expect_provider_missing(got: tuple) -> None:
    """``got`` is Lambda's not-found refusal for a capacity provider ARN."""
    head = "Capacity provider not found: arn:"
    tail = ". Check that the ARN is correct and the capacity provider exists in this Region."
    code, message = got
    assert (code == "ResourceNotFoundException" and message.startswith(head)
            and message.endswith(tail)), (
        f"refused with {code!r}; message opens with {head!r}: {message.startswith(head)!r}, "
        f"closes with Lambda's not-found advice: {message.endswith(tail)!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PermissionsConfig of AWS::Lambda::CapacityProvider is create-only: a new operator role
    plans and performs a replacement, while a tag change updates the same provider in place.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-capacityprovider.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-cpop-"),
                               TemplateBody=_template("OperatorOne", "first"),
                               Capabilities=["CAPABILITY_IAM"],
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda: _purge(cf, stack_id))
    created = _idle(cf, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"the provider stack ended {created['StackStatus']!r}")
    before = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}
    first = lam.get_capacity_provider(CapacityProviderName=before["FleetName"])["CapacityProvider"]
    assert (first["CapacityProviderArn"],
            first["PermissionsConfig"]["CapacityProviderOperatorRoleArn"]) == (
        before["FleetArn"], before["OneArn"]), (
        f"Lambda reads the stack's provider: {first['CapacityProviderArn'] == before['FleetArn']!r}"
        f"; runs as the first role: "
        f"{first['PermissionsConfig']['CapacityProviderOperatorRoleArn'] == before['OneArn']!r}")

    # control: a tag value change is planned and performed in place
    retag = _proposal(cf, stack_id, "sim2real-retag", _template("OperatorOne", "second"))
    assert _fleet_change(retag) == (["Fleet"], "Modify", "False", {"Tags": "Never"}), (
        f"a tag change planned {_fleet_change(retag)!r}")
    cf.execute_change_set(StackName=stack_id, ChangeSetName="sim2real-retag")
    retagged = _idle(cf, stack_id)
    assert retagged["StackStatus"] == "UPDATE_COMPLETE", (
        f"the tag change ended {retagged['StackStatus']!r}")
    kept = {o["OutputKey"]: o["OutputValue"] for o in retagged["Outputs"]}
    assert (kept["FleetName"], kept["FleetArn"]) == (before["FleetName"], before["FleetArn"]), (
        "the tag change gave the provider a new name or ARN")
    stage = lam.list_tags(Resource=before["FleetArn"])["Tags"].get("stage")
    assert stage == "second", f"Lambda reads the provider's stage tag as {stage!r}"
    still = lam.get_capacity_provider(CapacityProviderName=before["FleetName"])["CapacityProvider"]
    assert still["PermissionsConfig"]["CapacityProviderOperatorRoleArn"] == before["OneArn"], (
        "the tag change moved the provider off the first role")

    swap = _proposal(cf, stack_id, "sim2real-swap", _template("OperatorTwo", "second"))
    assert _fleet_change(swap) == (["Fleet"], "Modify", "True", {"PermissionsConfig": "Always"}), (
        f"an operator role change planned {_fleet_change(swap)!r}")
    cf.execute_change_set(StackName=stack_id, ChangeSetName="sim2real-swap")
    swapped = _idle(cf, stack_id)
    assert swapped["StackStatus"] == "UPDATE_COMPLETE", (
        f"the role change ended {swapped['StackStatus']!r}")
    after = {o["OutputKey"]: o["OutputValue"] for o in swapped["Outputs"]}
    assert after["FleetName"] != before["FleetName"], "the provider kept its name when replaced"

    second = lam.get_capacity_provider(CapacityProviderName=after["FleetName"])["CapacityProvider"]
    assert (second["CapacityProviderArn"],
            second["PermissionsConfig"]["CapacityProviderOperatorRoleArn"]) == (
        after["FleetArn"], before["TwoArn"]), (
        f"Lambda reads the replacement: {second['CapacityProviderArn'] == after['FleetArn']!r}; "
        f"runs as the second role: "
        f"{second['PermissionsConfig']['CapacityProviderOperatorRoleArn'] == before['TwoArn']!r}")
    _expect_provider_missing(_gone(lam, before["FleetName"]))

    _purge(cf, stack_id)
    _expect_provider_missing(_gone(lam, after["FleetName"]))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
