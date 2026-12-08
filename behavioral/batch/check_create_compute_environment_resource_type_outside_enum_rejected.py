"""create-compute-environment-resource-type-outside-enum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-compute-environment-resource-type-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["batch"]

_TAG = {"sim2real": "compute-resource-type"}

def _gone_on(*codes):
    """Wrap a delete so that only the resource's own not-found codes count as already deleted."""

    def wrap(undo):
        def run_undo():
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] in codes:
                    return
                raise

        return run_undo

    return wrap


def _ce(batch, name):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _settle(ctx, batch, name, budget_s=420):
    """Poll until the compute environment leaves CREATING/UPDATING; return its description."""
    deadline = time.monotonic() + min(budget_s, ctx.time_left() - 30)
    while True:
        ce = _ce(batch, name)
        assert ce is not None, f"compute environment {name!r} is not described"
        if ce["status"] not in ("CREATING", "UPDATING"):
            return ce
        assert time.monotonic() < deadline, f"compute environment still {ce['status']!r}"
        time.sleep(2)


def _remove_ce(ctx, batch, name, state):
    """Disable, delete and wait until the compute environment no longer describes."""
    ce = _ce(batch, name)
    if ce is None:
        state["ce_gone"] = True
        return
    deadline = time.monotonic() + 480
    while ce is not None and ce["status"] in ("CREATING", "UPDATING"):
        assert time.monotonic() < deadline, f"compute environment {name!r} stuck {ce['status']!r}"
        time.sleep(2)
        ce = _ce(batch, name)
    if ce is not None and ce["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        ce = _ce(batch, name)
        while ce is not None and ce["status"] == "UPDATING":
            assert time.monotonic() < deadline, f"compute environment {name!r} stuck UPDATING"
            time.sleep(2)
            ce = _ce(batch, name)
    if ce is not None and ce["status"] != "DELETING":
        batch.delete_compute_environment(computeEnvironment=name)
    while _ce(batch, name) is not None:
        assert time.monotonic() < deadline, f"compute environment {name!r} still present after delete"
        time.sleep(2)
    state["ce_gone"] = True


def _network(ctx, ec2, state):
    """A VPC with one public subnet and a security group."""
    tag = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": _TAG["sim2real"]},
                                                        {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-")}]}]

    def guarded(undo, what):
        def run_undo():
            if not state.get("ce_gone"):
                raise AssertionError(f"{what} kept: the compute environment using it was not confirmed deleted")
            undo()

        return run_undo

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "no available zone in the region"

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=tag("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(guarded(_gone_on("InvalidVpcID.NotFound")(lambda: ec2.delete_vpc(VpcId=vpc_id)), vpc_id))
    assert vpc_id.startswith("vpc-"), f"VpcId has an unexpected shape: {vpc_id!r}"

    igw_id = ec2.create_internet_gateway(TagSpecifications=tag("internet-gateway"))["InternetGateway"][
        "InternetGatewayId"
    ]
    ctx.on_cleanup(
        guarded(
            _gone_on("InvalidInternetGatewayID.NotFound")(
                lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id)
            ),
            igw_id,
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        guarded(
            _gone_on("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")(
                lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
            ),
            igw_id,
        )
    )
    main_rt = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=zones[0], TagSpecifications=tag("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        guarded(_gone_on("InvalidSubnetID.NotFound")(lambda: ec2.delete_subnet(SubnetId=subnet_id)), subnet_id)
    )
    assert subnet_id.startswith("subnet-"), f"SubnetId has an unexpected shape: {subnet_id!r}"
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real batch compute environment",
        VpcId=vpc_id,
        TagSpecifications=tag("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        guarded(_gone_on("InvalidGroup.NotFound")(lambda: ec2.delete_security_group(GroupId=sg_id)), sg_id)
    )
    assert sg_id.startswith("sg-"), f"GroupId has an unexpected shape: {sg_id!r}"
    return subnet_id, sg_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A managed compute environment whose compute resource type is outside the allowed values is
    refused naming that type and never created; the identical request with FARGATE becomes VALID.
    """
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    state: dict = {}
    subnet_id, sg_id = _network(ctx, ec2, state)
    name = ctx.unique_name("sim2real-behav-ce-")

    def create(kind):
        return batch.create_compute_environment(
            computeEnvironmentName=name,
            type="MANAGED",
            state="ENABLED",
            computeResources={"type": kind, "maxvCpus": 1, "subnets": [subnet_id], "securityGroupIds": [sg_id]},
            tags=_TAG,
        )

    # Runs on every path: it confirms the name is absent (or removes it) before the network goes.
    ctx.on_cleanup(lambda: _remove_ce(ctx, batch, name, state))
    try:
        result = create("FARGATE_ARM")
    except ClientError as exc:
        err = exc.response["Error"]
        code, message, rid = err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["RequestId"]
    else:
        raise AssertionError(f"type FARGATE_ARM was accepted: {result!r}")
    assert code == "ClientException", f"type FARGATE_ARM was refused with {code!r}"
    assert message == f"Error executing request, Exception : Invalid compute resource type FARGATE_ARM., RequestId: {rid}", (
        f"type FARGATE_ARM refused with {message!r}"
    )
    assert _ce(batch, name) is None, "the refused compute environment is described"

    created = create("FARGATE")
    ce_arn = created["computeEnvironmentArn"]
    assert ce_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{name}", (
        f"computeEnvironmentArn: {ce_arn!r}"
    )
    ready = _settle(ctx, batch, name)
    assert ready["status"] == "VALID", f"compute environment became {ready['status']!r}: {ready.get('statusReason')!r}"
    assert ready["computeResources"]["type"] == "FARGATE", f"stored type: {ready['computeResources']['type']!r}"
    assert ready["computeResources"]["subnets"] == [subnet_id], f"stored subnets: {ready['computeResources']['subnets']!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
