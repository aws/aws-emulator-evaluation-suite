"""create-environment-micro-class-two-webservers-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-environment-micro-class-two-webservers-rejected"
GROUP = "validation"
SERVICES = ["mwaa"]

_DAGS = "dags"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted request raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _refused_past_role_trust(ctx, fn) -> tuple[str, str]:
    """``_refused(fn)``, sent again (at most 8 times) while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(8):
        code, message = _refused(fn)
        left = ctx.time_left()
        left = 300.0 if left is None else left
        if not message.startswith("Failed to assume role") or attempt == 7 or left < 60:
            return code, message
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable: the loop returns on its last attempt")


def _vpc_with_two_subnets(ctx, ec2) -> dict:
    """A tagged VPC with one subnet in each of two zones and a security group; nothing routes out."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]  # noqa: E731
    vpc_id = ec2.create_vpc(CidrBlock="10.164.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"two availability zones are needed; the region lists {zones!r}"
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.164.{index + 4}.0/24", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnet_ids.append(subnet_id)
    group_id = ec2.create_security_group(
        VpcId=vpc_id, GroupName=ctx.unique_name("sim2real-mwaa-websrv-sg-"),
        Description="sim2real web server count refusal", TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    return {"SubnetIds": subnet_ids, "SecurityGroupIds": [group_id]}


def _remove_if_created(ctx, mwaa, name: str) -> None:
    """Delete an environment a refused create should never have made, and wait until it is gone."""
    deleted = False
    pause = 2.0
    while True:
        try:
            status = mwaa.get_environment(Name=name)["Environment"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status not in ("CREATING", "UPDATING", "DELETING", "PENDING"):
            _teardown(lambda: mwaa.delete_environment(Name=name), "ResourceNotFoundException")()
            deleted = True
        left = ctx.time_left()
        if left is not None and left < 30:
            raise AssertionError(f"environment {name} still {status!r} when the teardown ran out of time")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEnvironment refuses two web servers on the mw1.micro class with a ValidationException
    naming the class, while one web server on mw1.micro and two on mw1.small pass that rule and are
    refused only for the role's S3 access; no environment exists afterwards.

    Reference: https://docs.aws.amazon.com/mwaa/latest/API/API_CreateEnvironment.html
    Reference: https://docs.aws.amazon.com/mwaa/latest/userguide/environment-class.html
    """
    mwaa = ctx.client("mwaa")
    iam = ctx.client("iam")
    network = _vpc_with_two_subnets(ctx, ctx.client("ec2"))

    role_name = ctx.unique_name("sim2real-mwaa-websrv-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["airflow.amazonaws.com", "airflow-env.amazonaws.com"]},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    env_name = ctx.unique_name("sim2real-mwaa-websrv-")
    # The bucket is never created and the role holds no S3 permission, so no request can provision.
    bucket = ctx.unique_name("sim2real-mwaa-websrv-src-").lower()
    request = {
        "Name": env_name,
        "ExecutionRoleArn": role_arn,
        "SourceBucketArn": f"arn:{role_arn.split(':')[1]}:s3:::{bucket}",
        "DagS3Path": _DAGS,
        "NetworkConfiguration": network,
        "Tags": {"sim2real": CHECK},
    }
    access_refusal = (
        "ValidationException",
        f"Provided role does not have sufficient permissions for s3 location {bucket}/{_DAGS}",
    )
    ctx.on_cleanup(lambda: _remove_if_created(ctx, mwaa, env_name))

    micro_pair = _refused_past_role_trust(ctx, lambda: mwaa.create_environment(
        **request, EnvironmentClass="mw1.micro", MinWebservers=2, MaxWebservers=2
    ))
    assert micro_pair == (
        "ValidationException", "The web server count for environment class mw1.micro must be 1."
    ), f"two web servers on mw1.micro answered {micro_pair!r}"

    # Legal neighbours: the single web server mw1.micro allows, and the pair a larger class allows.
    micro_single = _refused_past_role_trust(ctx, lambda: mwaa.create_environment(
        **request, EnvironmentClass="mw1.micro", MinWebservers=1, MaxWebservers=1
    ))
    assert micro_single == access_refusal, (
        f"one web server on mw1.micro should pass the count rule; got {micro_single!r}"
    )
    small_pair = _refused_past_role_trust(ctx, lambda: mwaa.create_environment(
        **request, EnvironmentClass="mw1.small", MinWebservers=2, MaxWebservers=2
    ))
    assert small_pair == access_refusal, (
        f"two web servers on mw1.small should pass the count rule; got {small_pair!r}"
    )

    lookup = _refused(lambda: mwaa.get_environment(Name=env_name))
    assert lookup == ("ResourceNotFoundException", f"Environment {env_name} not found."), (
        f"after the refused creates GetEnvironment answered {lookup!r}"
    )
    names = []
    for page in mwaa.get_paginator("list_environments").paginate():
        names.extend(page["Environments"])
    assert env_name not in names, f"the refused environment is listed among {len(names)} environment(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
