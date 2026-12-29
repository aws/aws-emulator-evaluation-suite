"""create-environment-team-folder-inside-global-folder-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-environment-team-folder-inside-global-folder-rejected"
GROUP = "validation"
SERVICES = ["mwaa"]

TEAM = "analytics-crew"
GLOBAL_DAGS = "dags/"
NESTED_DAGS = "dags/analytics/"
SIBLING_DAGS = "dags-analytics/"
# A request naming a portal and identity store is refused before either is looked up.
IDENTITY_CENTER = {"StartUrl": "https://example.com/start", "IdentityStoreId": "d-0000000000"}


def _teardown(undo, *not_found):
    """Cleanup that runs undo(); only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """(code, message) of the error call() raises; an accepted call fails the check."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _refused_after_role_settles(ctx, call):
    """_refused(call), sent again (8 tries at most) while the answer is that the new role cannot be assumed."""
    for attempt in range(7):
        code, message = _refused(call)
        left = ctx.time_left()
        if not message.startswith("Failed to assume role") or (left is not None and left < 60):
            return code, message
        time.sleep(min(2 ** attempt, 15))
    return _refused(call)


def _isolated_network(ctx, ec2, octet):
    """A tagged VPC with one subnet in each of two zones and a security group, no route out."""
    marks = [{"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock=f"10.{octet}.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc id {vpc_id!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"two available zones are needed, the region lists {zones!r}"
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.{octet}.{index * 16}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnet_ids.append(subnet_id)
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-mwaa-sg-"),
        Description="sim2real airflow refusal network",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    return {"SubnetIds": subnet_ids, "SecurityGroupIds": [group_id]}


def _execution_role(ctx, iam):
    """A role the Airflow service may assume, holding no permission at all."""
    role_name = ctx.unique_name("sim2real-mwaa-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": ["airflow.amazonaws.com", "airflow-env.amazonaws.com"]},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn.endswith(f":role/{role_name}"), f"CreateRole returned ARN {role_arn!r}"
    return role_arn


def _remove_environment(ctx, mwaa, name):
    """Delete the environment should a create have been accepted, and wait until it reads as not found."""
    pause = 2.0
    delete_sent = False
    for _ in range(25):
        try:
            status = mwaa.get_environment(Name=name)["Environment"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not delete_sent and status not in ("CREATING", "DELETING", "UPDATING"):
            _teardown(lambda: mwaa.delete_environment(Name=name), "ResourceNotFoundException")()
            delete_sent = True
        left = ctx.time_left()
        if left is not None and left < 20:
            break
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"environment {name} still exists at the end of cleanup")


def _assert_no_environment(mwaa, name):
    """The refused name reads as not found and no ListEnvironments page names it."""
    got = _refused(lambda: mwaa.get_environment(Name=name))
    assert got == ("ResourceNotFoundException", f"Environment {name} not found."), (
        f"GetEnvironment after the refusals answered {got!r}"
    )
    names = []
    for page in mwaa.get_paginator("list_environments").paginate():
        names.extend(page["Environments"])
    assert name not in names, f"ListEnvironments names the refused environment among {len(names)}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEnvironment refuses a team DAG folder that sits under the global DAG folder, naming both
    S3 paths and their owners, while a sibling prefix that only shares leading characters passes the
    overlap rule and is refused for the role's S3 access; no environment exists afterwards.

    Reference: https://docs.aws.amazon.com/mwaa/latest/userguide/multi-team-environments.html
    """
    mwaa = ctx.client("mwaa")
    network = _isolated_network(ctx, ctx.client("ec2"), 82)
    role_arn = _execution_role(ctx, ctx.client("iam"))
    env_name = ctx.unique_name("sim2real-mwaa-nest-")
    # The bucket is never created and the role may not read S3: no request here can provision.
    bucket = ctx.unique_name("sim2real-mwaa-nest-dags-").lower()
    ctx.on_cleanup(lambda: _remove_environment(ctx, mwaa, env_name))
    s3_refusal = f"Provided role does not have sufficient permissions for s3 location {bucket}/{GLOBAL_DAGS}"

    def request(team_path):
        return {
            "Name": env_name,
            "ExecutionRoleArn": role_arn,
            "SourceBucketArn": f"arn:aws:s3:::{bucket}",
            "DagS3Path": GLOBAL_DAGS,
            "NetworkConfiguration": network,
            "WebserverAccessMode": "PUBLIC_ONLY",
            "IdentityCenterConfiguration": IDENTITY_CENTER,
            "Teams": {TEAM: {"SourceBucketArn": f"arn:aws:s3:::{bucket}", "DagS3Path": team_path}},
        }

    nested = request(NESTED_DAGS)
    got = _refused_after_role_settles(ctx, lambda: mwaa.create_environment(**nested))
    assert got == (
        "ValidationException",
        "Each SourceBucket/DAGS3Path must be not a substring of any other SourceBucket/DAGS3Path "
        "(there must be no overlap between Dags in global and teams scope). Overlapping paths: "
        f"s3://{bucket}/{NESTED_DAGS} ({TEAM}), s3://{bucket}/{GLOBAL_DAGS} (global)",
    ), f"CreateEnvironment with team folder {NESTED_DAGS!r} under {GLOBAL_DAGS!r} answered {got!r}"

    # Legal neighbour: the S3 prefix "dags/" does not contain "dags-analytics/".
    sibling = request(SIBLING_DAGS)
    near = _refused_after_role_settles(ctx, lambda: mwaa.create_environment(**sibling))
    assert near == ("ValidationException", s3_refusal), (
        f"CreateEnvironment with team folder {SIBLING_DAGS!r} answered {near!r}"
    )

    _assert_no_environment(mwaa, env_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
