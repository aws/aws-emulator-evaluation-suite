"""create-compute-environment-allocation-strategy-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-compute-environment-allocation-strategy-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["batch"]

_LABEL = "allocation-strategy"
_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}
# What a container instance needs to join the cluster Batch manages and run jobs on it.
_INSTANCE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ecs:CreateCluster",
                "ecs:DeregisterContainerInstance",
                "ecs:DiscoverPollEndpoint",
                "ecs:Poll",
                "ecs:RegisterContainerInstance",
                "ecs:StartTelemetrySession",
                "ecs:Submit*",
                "ecs:UpdateContainerInstancesState",
                "logs:CreateLogStream",
                "logs:PutLogEvents",
            ],
            "Resource": "*",
        }
    ],
}


def _undo(fn, *gone):
    """A cleanup running ``fn``; only the resource's own not-found codes count as already deleted."""

    def run_undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _after_ce(state, fn, what):
    """A cleanup that refuses to run while the compute environment using ``what`` may remain."""

    def run_undo():
        if not state.get("ce_gone"):
            raise AssertionError(f"{what} kept: the compute environment using it was not confirmed deleted")
        fn()

    return run_undo


def _refusal(fn):
    """(code, message, request id) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the compute environment was created: {result!r}")


def _ce(batch, name):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _settled(ctx, batch, name, budget_s):
    """The compute environment once its status leaves CREATING/UPDATING, or None if absent."""
    deadline = time.monotonic() + min(budget_s, max((ctx.time_left() or 900.0) - 30, 30))
    while True:
        ce = _ce(batch, name)
        if ce is None or ce["status"] not in ("CREATING", "UPDATING"):
            return ce
        assert time.monotonic() < deadline, f"compute environment still {ce['status']!r}"
        time.sleep(2)


def _remove_ce(ctx, batch, name, state):
    """Disable, delete and wait until the compute environment no longer describes."""
    ce = _settled(ctx, batch, name, 300)
    if ce is not None:
        if ce["state"] != "DISABLED":
            batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
            ce = _settled(ctx, batch, name, 300)
        if ce is not None and ce["status"] != "DELETING":
            batch.delete_compute_environment(computeEnvironment=name)
        deadline = time.monotonic() + 420
        while _ce(batch, name) is not None:
            assert time.monotonic() < deadline, f"compute environment {name!r} still describes after delete"
            time.sleep(2)
    state["ce_gone"] = True


def _instance_profile(ctx, iam, state):
    """An instance profile whose role container instances assume; deleted only after the CE."""
    role = ctx.unique_name("sim2real-behav-cei-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )
    ctx.on_cleanup(_after_ce(state, _undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"), role))
    iam.put_role_policy(RoleName=role, PolicyName="container-instance", PolicyDocument=json.dumps(_INSTANCE_POLICY))
    ctx.on_cleanup(
        _after_ce(
            state,
            _undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="container-instance"), "NoSuchEntity"),
            role,
        )
    )
    arn = iam.create_instance_profile(InstanceProfileName=role, Tags=[{"Key": "sim2real", "Value": _LABEL}])[
        "InstanceProfile"
    ]["Arn"]
    ctx.on_cleanup(
        _after_ce(state, _undo(lambda: iam.delete_instance_profile(InstanceProfileName=role), "NoSuchEntity"), role)
    )
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(
        _after_ce(
            state,
            _undo(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=role, RoleName=role), "NoSuchEntity"),
            role,
        )
    )
    return arn


def _network(ctx, ec2, state):
    """A VPC with one public subnet and a security group, kept until the CE is gone."""

    def spec(kind):
        return [
            {
                "ResourceType": kind,
                "Tags": [
                    {"Key": "sim2real", "Value": _LABEL},
                    {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-ceas-")},
                ],
            }
        ]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region lists no available zone"

    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_after_ce(state, _undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"), vpc))
    igw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))["InternetGateway"][
        "InternetGatewayId"
    ]
    ctx.on_cleanup(
        _after_ce(
            state, _undo(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), "InvalidInternetGatewayID.NotFound"), igw
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(
        _after_ce(
            state,
            _undo(
                lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                "Gateway.NotAttached",
                "InvalidInternetGatewayID.NotFound",
            ),
            igw,
        )
    )
    table = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.83.4.0/24", AvailabilityZone=zones[0], TagSpecifications=spec("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_after_ce(state, _undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"), subnet))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-ceas-"),
        Description="sim2real batch allocation strategy",
        VpcId=vpc,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        _after_ce(state, _undo(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"), group)
    )
    return subnet, group


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EC2 compute environment whose allocation strategy is outside the allowed values is refused
    and never created; the identical request with BEST_FIT_PROGRESSIVE becomes VALID and stores it.
    """
    batch = ctx.client("batch")
    state: dict = {}
    subnet, group = _network(ctx, ctx.client("ec2"), state)
    profile_arn = _instance_profile(ctx, ctx.client("iam"), state)
    name = ctx.unique_name("sim2real-behav-ceas-")

    def create(strategy):
        return batch.create_compute_environment(
            computeEnvironmentName=name,
            type="MANAGED",
            state="ENABLED",
            computeResources={
                "type": "EC2",
                "allocationStrategy": strategy,
                "minvCpus": 0,
                "desiredvCpus": 0,
                "maxvCpus": 2,
                "instanceTypes": ["m5.large"],
                "subnets": [subnet],
                "securityGroupIds": [group],
                "instanceRole": profile_arn,
                "tags": {"sim2real": _LABEL},
            },
            tags={"sim2real": _LABEL},
        )

    # Registered before either create: it confirms the name is absent, or removes it, before
    # the network and the instance profile go.
    ctx.on_cleanup(lambda: _remove_ce(ctx, batch, name, state))

    code, message, rid = _refusal(lambda: create("LOWEST_PRICE"))
    assert code == "ClientException", f"allocation strategy LOWEST_PRICE was refused with {code!r}"
    assert message == (
        "Error executing request, Exception : Invalid compute resource allocation strategy LOWEST_PRICE "
        f"for type EC2., RequestId: {rid}"
    ), f"allocation strategy LOWEST_PRICE was refused with {message!r}"
    assert _ce(batch, name) is None, "the refused compute environment describes"

    created = create("BEST_FIT_PROGRESSIVE")
    assert created["computeEnvironmentArn"] == (
        f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{name}"
    ), f"computeEnvironmentArn: {created['computeEnvironmentArn']!r}"
    ready = _settled(ctx, batch, name, 420)
    assert ready is not None and ready["status"] == "VALID", (
        f"compute environment became {ready and ready['status']!r}: {ready and ready.get('statusReason')!r}"
    )
    stored = ready["computeResources"]
    assert stored["allocationStrategy"] == "BEST_FIT_PROGRESSIVE", (
        f"stored allocation strategy: {stored.get('allocationStrategy')!r}"
    )
    assert (stored["type"], stored["subnets"], stored["securityGroupIds"]) == ("EC2", [subnet], [group]), (
        f"stored compute resources: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
