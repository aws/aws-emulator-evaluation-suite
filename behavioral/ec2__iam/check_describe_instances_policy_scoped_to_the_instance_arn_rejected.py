"""describe-instances-policy-scoped-to-the-instance-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-policy-scoped-to-the-instance-arn-rejected"
GROUP = "overly-permissive"
SERVICES = ["ec2", "iam"]

_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INLINE = "describe-scope"
_DENIED = "UnauthorizedOperation"
_GRANT_WAIT_S = 240.0


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _labels(name: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]


def _document(resource) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ec2:DescribeAvailabilityZones", "Resource": "*"},
            {"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": resource},
        ],
    })


def _assume(sts, role_arn: str, session: str) -> dict:
    """Credentials for ``role_arn``; a new role's trust policy needs a moment to take effect."""
    delay = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _zone_for(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"
    return zones[0]


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ec2:DescribeInstances has no resource-level permissions: a policy naming the instance's own
    ARN is refused UnauthorizedOperation even for that instance, and Resource "*" lets it through.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_policies.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-xsvc-dscope-")
    caller = sts.get_caller_identity()["Arn"]
    partition = caller.split(":")[1]

    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _labels(name)}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert vpc.startswith("vpc-"), f"CreateVpc returned {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.64.0.0/26", AvailabilityZone=_zone_for(ec2),
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": _labels(name)}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned {subnet!r}"

    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_AMI_PARAMETER} resolved to {image!r}, not an AMI id"
    launched = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[{"ResourceType": "instance", "Tags": _labels(name)},
                           {"ResourceType": "volume", "Tags": _labels(name)}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, launched), "InvalidInstanceID.NotFound"))
    assert launched.startswith("i-"), f"RunInstances returned instance id {launched!r}"
    instance_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:instance/{launched}"

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_INLINE, PolicyDocument=_document(instance_arn))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_INLINE),
                             "NoSuchEntity"))
    creds = _assume(sts, role_arn, "scoped")
    scoped = ctx.client("ec2", creds=creds)
    session_arn = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{name}/scoped", (
        f"the restricted client signs as {session_arn!r}, not as the assumed role")

    # Positive control: the session works for an action its policy grants on "*".
    deadline = time.monotonic() + _GRANT_WAIT_S
    while True:
        try:
            zones = scoped.describe_availability_zones()["AvailabilityZones"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _DENIED or time.monotonic() > deadline:
                raise
        time.sleep(2.0)
    assert zones and all(z["RegionName"] == ctx.region for z in zones), (
        f"the role's DescribeAvailabilityZones returned {zones!r}")

    code, message = _error(lambda: scoped.describe_instances(InstanceIds=[launched]))
    assert code == _DENIED, f"DescribeInstances under an instance-ARN policy answered {code!r}"
    # The message ends with an authorization id minted per request, so it is matched around it.
    auth_id = message.rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[a-z0-9]{8,64}", auth_id), f"authorization id {auth_id!r} in {message!r}"
    assert message.startswith(
        f"You are not authorized to perform this operation. User: {session_arn} is not "
        f"authorized to perform: ec2:DescribeInstances because no identity-based policy allows "
        f"the ec2:DescribeInstances action. Go to "
    ) and message.endswith(
        f"/{auth_id} for complete details, or call the GetRequestAuthorizationDetails API with "
        f"the following authorization id: {auth_id}"
    ), f"DescribeInstances under a policy naming the instance ARN answered {message!r}"

    owner_view = ec2.describe_instances(InstanceIds=[launched])["Reservations"]
    assert [i["InstanceId"] for r in owner_view for i in r["Instances"]] == [launched], (
        f"the owner's read of the instance returned {owner_view!r}")

    iam.put_role_policy(RoleName=name, PolicyName=_INLINE, PolicyDocument=_document("*"))
    deadline = time.monotonic() + _GRANT_WAIT_S
    while True:
        try:
            seen = scoped.describe_instances(InstanceIds=[launched])["Reservations"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _DENIED or time.monotonic() > deadline:
                raise
        time.sleep(2.0)
    instances = [i for r in seen for i in r["Instances"]]
    assert [i["InstanceId"] for i in instances] == [launched], (
        f"with Resource '*' the role's DescribeInstances returned ids "
        f"{[i['InstanceId'] for i in instances]!r}, expected only the launched instance")
    assert instances[0]["SubnetId"] == subnet and instances[0]["InstanceType"] == _TYPE, (
        f"the role sees subnet {instances[0]['SubnetId']!r} and type "
        f"{instances[0]['InstanceType']!r}, expected the launch's own")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
