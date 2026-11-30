"""placement-group-with-a-running-member-refuses-deletion."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "placement-group-with-a-running-member-refuses-deletion"
GROUP = "state-machine"
SERVICES = ['ec2']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) that ``fn`` raises. An unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tag_spec(rtype: str, name: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": name}]}]


def _zone(ec2) -> str:
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    return sorted(z["ZoneName"] for z in zones)[0]


def _poll(probe, predicate, *, what: str, budget_s: float = 240.0, interval_s: float = 2.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if predicate(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not met within {budget_s}s; last value {value!r}")
        time.sleep(interval_s)


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _terminate(ec2, instance_id: str):
    def undo() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _poll(lambda: _instance(ec2, instance_id)["State"]["Name"], lambda s: s == "terminated",
              what=f"{instance_id} terminated", budget_s=600)
    return _teardown(undo, "InvalidInstanceID.NotFound")


def _network(ctx, ec2, name: str, cidr: str, **vpc_kwargs) -> tuple[str, str, str]:
    """A VPC with one subnet in the first zone: (vpc_id, subnet_id, zone)."""
    zone = _zone(ec2)
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tag_spec("vpc", name),
                            **vpc_kwargs)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    return vpc_id, subnet_id, zone


def _image(ctx) -> str:
    return ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]

def _launch(ctx, ec2, name, subnet_id, **kw):
    instance_id = ec2.run_instances(
        ImageId=_image(ctx), InstanceType=kw.pop("InstanceType", "t3.micro"), MinCount=1, MaxCount=1,
        SubnetId=subnet_id, **kw)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_terminate(ec2, instance_id))

    def _state():
        try:
            return _instance(ec2, instance_id)["State"]["Name"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return None
            raise

    _poll(_state, lambda s: s == "running", what=f"{instance_id} running")
    return instance_id


def _delete_pg(ec2, name) -> bool:
    try:
        ec2.delete_placement_group(GroupName=name)
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidPlacementGroup.InUse":
            return False
        raise


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """DeletePlacementGroup on a spread group that still holds a running instance is refused with
    InvalidPlacementGroup.InUse, and the group stays describable."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-pginuse-")
    _, subnet_id, _ = _network(ctx, ec2, name, "10.205.0.0/24")
    ec2.create_placement_group(GroupName=name, Strategy="spread", TagSpecifications=_tag_spec("placement-group", name))
    ctx.on_cleanup(_teardown(lambda: _poll(lambda: _delete_pg(ec2, name), lambda ok: ok,
                                           what=f"placement group {name} deleted", budget_s=600),
                             "InvalidPlacementGroup.Unknown"))
    instance_id = _launch(ctx, ec2, name, subnet_id, Placement={"GroupName": name},
                          TagSpecifications=_tag_spec("instance", name))
    code, message = _error(lambda: ec2.delete_placement_group(GroupName=name))
    assert (code, message) == ("InvalidPlacementGroup.InUse", f"The placement group '{name}' is in use and may not be deleted."), (
        f"deleting a group holding {instance_id} answered {(code, message)!r}")
    groups = ec2.describe_placement_groups(GroupNames=[name])["PlacementGroups"]
    assert [g["GroupName"] for g in groups] == [name], f"the group reads {groups!r} after the refused delete"
    assert _instance(ec2, instance_id)["Placement"].get("GroupName") == name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
