"""create-environment-airflow-version-outside-supported-set-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-environment-airflow-version-outside-supported-set-rejected"
GROUP = "validation"
SERVICES = ["mwaa"]

# Newest documented release of each major line, the supported versions furthest from end of support.
SUPPORTED_VERSIONS = ("2.11.0", "3.0.6")
UNSUPPORTED_VERSION = "2.7.3"
VPC_CIDR = "10.144.0.0/16"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEnvironment refuses AirflowVersion 2.7.3 with a ValidationException naming it, while
    the newest documented 2.x and 3.x versions in the same request pass the version check and are
    refused only later for the execution role's missing S3 access; no environment is left under it.

    Reference: https://docs.aws.amazon.com/mwaa/latest/userguide/airflow-versions.html
    """
    mwaa = ctx.client("mwaa")
    env_name = ctx.unique_name("sim2real-mwaa-ver-")
    subnet_ids, sg_id = _isolated_network(ctx, ctx.client("ec2"), env_name)
    role_arn = _service_role(ctx, ctx.client("iam"), ctx.unique_name("sim2real-mwaa-ver-role-"))

    # The bucket is never created and the role holds no S3 permission, so no request can provision.
    bucket = ctx.unique_name("sim2real-mwaa-ver-src-").lower()
    request = {
        "Name": env_name,
        "ExecutionRoleArn": role_arn,
        "SourceBucketArn": f"arn:aws:s3:::{bucket}",
        "DagS3Path": "dags",
        "NetworkConfiguration": {"SubnetIds": subnet_ids, "SecurityGroupIds": [sg_id]},
        "EnvironmentClass": "mw1.small",
        "Tags": {"sim2real": CHECK},
    }
    ctx.on_cleanup(lambda: _drop_environment(ctx, mwaa, env_name))
    s3_refusal = (
        "ValidationException",
        f"Provided role does not have sufficient permissions for s3 location {bucket}/dags",
    )

    got = _refusal_after_role_settles(
        ctx, lambda: mwaa.create_environment(**request, AirflowVersion=UNSUPPORTED_VERSION)
    )
    assert got == (
        "ValidationException",
        f"The Airflow version is invalid: {UNSUPPORTED_VERSION}. "
        "Please refer to AWS documentation for the supported versions.",
    ), (
        f"CreateEnvironment with AirflowVersion {UNSUPPORTED_VERSION!r} answered {got!r}"
    )

    # Legal neighbours: each supported version passes the version check in the same request.
    for version in SUPPORTED_VERSIONS:
        seen = _refusal_after_role_settles(
            ctx, lambda v=version: mwaa.create_environment(**request, AirflowVersion=v)
        )
        assert seen == s3_refusal, (
            f"CreateEnvironment with documented AirflowVersion {version!r} answered {seen!r}, "
            f"expected the later S3 permission refusal {s3_refusal!r}"
        )

    missing = _refusal(lambda: mwaa.get_environment(Name=env_name))
    assert missing == ("ResourceNotFoundException", f"Environment {env_name} not found."), (
        f"GetEnvironment after the refused creates answered {missing!r}"
    )


def _isolated_network(ctx, ec2, label):
    """Own VPC with no route out, two subnets in distinct zones and one security group."""
    spec = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}
    ]
    vpc_id = ec2.create_vpc(CidrBlock=VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc gave id {vpc_id!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"two available zones are needed, the region lists {zones!r}"
    subnet_ids = []
    for octet, zone in ((16, zones[0]), (17, zones[1])):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.144.{octet}.0/24", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_undo(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"CreateSubnet gave id {sid!r}"
        subnet_ids.append(sid)
    sg_id = ec2.create_security_group(
        GroupName=label, Description="sim2real environment request validation", VpcId=vpc_id,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"CreateSecurityGroup gave id {sg_id!r}"
    return subnet_ids, sg_id


def _service_role(ctx, iam, name):
    """A role MWAA may assume that carries no permission at all."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["airflow-env.amazonaws.com", "airflow.amazonaws.com"]},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole gave ARN {arn!r}"
    )
    return arn


def _undo(delete, *gone_codes):
    """Cleanup callable: only the resource's not-found codes count as done; other errors raise."""

    def call():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(call):
    """(code, message) of the ClientError call() raises; an answer instead is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _refusal_after_role_settles(ctx, call):
    """_refusal(call), retried (at most 8 tries) while the fresh role is not yet assumable."""
    code, message = _refusal(call)
    for attempt in range(7):
        left = ctx.time_left()
        left = 900.0 if left is None else left
        if not message.startswith("Failed to assume role") or left < 60:
            break
        time.sleep(min(2 ** attempt, 16))
        code, message = _refusal(call)
    return code, message


def _drop_environment(ctx, mwaa, name):
    """Delete the environment if a create was accepted, then poll until it is not found."""
    pause = 2
    for _ in range(30):
        try:
            status = mwaa.get_environment(Name=name)["Environment"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "DELETING", "UPDATING"):
            _undo(lambda: mwaa.delete_environment(Name=name), "ResourceNotFoundException")()
        left = ctx.time_left()
        if left is not None and left < 30:
            break
        time.sleep(pause)
        pause = min(pause * 2, 30)
    raise AssertionError(f"environment {name} still present when cleanup time ran out")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
