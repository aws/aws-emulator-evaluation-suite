"""create-environment-unlisted-environment-class-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-environment-unlisted-environment-class-rejected"
GROUP = "validation"
SERVICES = ["mwaa"]

UNLISTED_CLASS = "mw1.nano"
LISTED_CLASS = "mw1.micro"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEnvironment refuses the unlisted EnvironmentClass mw1.nano with a message naming the
    class, once its subnets verify, while the listed mw1.micro in the same request passes the class
    check and is refused for the role's S3 access; no environment exists under the name afterwards.

    Reference: https://docs.aws.amazon.com/mwaa/latest/userguide/environment-class.html
    """
    mwaa = ctx.client("mwaa")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    env_name = ctx.unique_name("sim2real-mwaa-class-")
    label = ctx.unique_name("sim2real-mwaa-class-net-")

    subnets, group_id = _private_network(ctx, ec2, label)

    role_name = ctx.unique_name("sim2real-mwaa-class-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_airflow_trust()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    # The role holds no S3 permission and the bucket is never created, so no request can provision.
    request = {
        "Name": env_name,
        "ExecutionRoleArn": role_arn,
        "SourceBucketArn": "arn:aws:s3:::" + ctx.unique_name("sim2real-mwaa-class-dags-").lower(),
        "DagS3Path": "dags",
        "NetworkConfiguration": {"SubnetIds": subnets, "SecurityGroupIds": [group_id]},
        "EnvironmentClass": UNLISTED_CLASS,
    }
    ctx.on_cleanup(lambda: _delete_environment_and_wait(ctx, mwaa, env_name))
    code, message = _refusal_once_role_visible(ctx, lambda: mwaa.create_environment(**request))
    assert (code, message) == (
        "ValidationException",
        f"The environment class is invalid: {UNLISTED_CLASS}."
        "Please refer to AWS documentation for the supported classes.",
    ), f"CreateEnvironment with class {UNLISTED_CLASS!r} answered {(code, message)!r}"

    # Legal neighbour: a listed class in the identical request passes the class check.
    listed = dict(request, EnvironmentClass=LISTED_CLASS)
    near_code, near_message = _refusal_once_role_visible(ctx, lambda: mwaa.create_environment(**listed))
    bucket_name = request["SourceBucketArn"].split(":::", 1)[1]
    assert (near_code, near_message) == (
        "ValidationException",
        f"Provided role does not have sufficient permissions for s3 location {bucket_name}/dags",
    ), (
        f"CreateEnvironment with class {LISTED_CLASS!r} answered {(near_code, near_message)!r}"
    )

    # Effect absent: the refused creates left no environment behind.
    get_code, get_message = _refusal(lambda: mwaa.get_environment(Name=env_name))
    assert (get_code, get_message) == (
        "ResourceNotFoundException",
        f"Environment {env_name} not found.",
    ), f"after the refusal GetEnvironment answered {(get_code, get_message)!r}"

    # Control: the service answers an ordinary read, and no page of it names the refused environment.
    listed_names = []
    for page in mwaa.get_paginator("list_environments").paginate(PaginationConfig={"PageSize": 25}):
        assert isinstance(page.get("Environments"), list), f"ListEnvironments page {page!r}"
        listed_names.extend(page["Environments"])
    assert env_name not in listed_names, "the refused environment is listed"


def _private_network(ctx, ec2, label):
    """A tagged VPC with two subnets in two zones and a security group; no route out."""
    marks = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}
    ]
    vpc_id = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=marks("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region offers {len(zones)} available zones, two are needed"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.91.{index}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=marks("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _gone_ok(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet returned {subnet_id!r}"
        subnets.append(subnet_id)
    group_id = ec2.create_security_group(
        GroupName=label,
        Description="sim2real environment class refusal",
        VpcId=vpc_id,
        TagSpecifications=marks("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        _gone_ok(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")
    )
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"CreateSecurityGroup returned {group_id!r}"
    return subnets, group_id


def _airflow_trust():
    """Trust policy letting the MWAA service principals assume the role."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": ["airflow.amazonaws.com", "airflow-env.amazonaws.com"]},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _gone_ok(delete, *missing_codes):
    """Cleanup callable: a delete answering one of the not-found codes is done; any other error raises."""

    def undo():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return undo


def _delete_environment_and_wait(ctx, mwaa, name):
    """Delete the environment if one exists and poll until GetEnvironment answers not found."""
    pause = 2
    while True:
        try:
            status = mwaa.get_environment(Name=name)["Environment"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "DELETING"):
            _gone_ok(lambda: mwaa.delete_environment(Name=name), "ResourceNotFoundException")()
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError(f"environment still present in status {status!r} when time ran out")
        time.sleep(pause)
        pause = min(pause * 2, 30)


def _refusal(call):
    """(code, message) of the error call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _refusal_once_role_visible(ctx, call):
    """_refusal(call), repeated (at most 8 tries) while the new role cannot yet be assumed."""
    for attempt in range(8):
        code, message = _refusal(call)
        about_role = message.startswith("Failed to assume role")
        left = ctx.time_left()
        if not about_role or attempt == 7 or (left is not None and left < 60):
            return code, message
        time.sleep(min(2 ** attempt, 15))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
