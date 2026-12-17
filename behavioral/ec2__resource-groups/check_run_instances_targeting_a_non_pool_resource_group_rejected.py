"""run-instances-targeting-a-non-pool-resource-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-targeting-a-non-pool-resource-group-rejected"
GROUP = "capacity-reservation-group"
SERVICES = ["ec2", "resource-groups"]

_TYPE = "t3.micro"
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_POOL = [
    {"Type": "AWS::EC2::CapacityReservationPool"},
    {"Type": "AWS::ResourceGroups::Generic",
     "Parameters": [{"Name": "allowed-resource-types", "Values": ["AWS::EC2::CapacityReservation"]}]},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 180.0))


def _spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _instance(ec2, iid: str):
    """The instance, or None while DescribeInstances does not know it yet."""
    try:
        res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0] if res else None


def _terminate(ctx, ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    _until(lambda: _instance(ec2, iid), lambda i: i is not None and i["State"]["Name"] == "terminated",
           "instance terminated", _cap(ctx, 300.0), 3.0)


def _delete_subnet(ec2, subnet: str) -> None:
    """Delete the subnet, waiting out the short hold a terminated instance's interface keeps."""
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return usable[0]


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _launched(ec2, name: str) -> list[str]:
    """Instances carrying this run's Name tag that are not shut down."""
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:Name", "Values": [name]},
        {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}])
    return [i["InstanceId"] for page in pages for r in page["Reservations"] for i in r["Instances"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch whose capacity target is a tag-query resource group, not a reservation pool,
    is refused as a group that does not exist; the same launch targeting a pool group runs.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/about-slg-types.html
    """
    ec2 = ctx.client("ec2")
    rg = ctx.client("resource-groups")
    name = ctx.unique_name("sim2real-xsvc-crquery-")
    zone = _zone(ec2)

    vpc = ec2.create_vpc(CidrBlock="10.48.0.0/16", TagSpecifications=_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.48.8.0/24", AvailabilityZone=zone,
                               TagSpecifications=_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ec2, subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"

    query = {"ResourceTypeFilters": ["AWS::EC2::CapacityReservation"],
             "TagFilters": [{"Key": "Name", "Values": [name]}]}
    query_arn = rg.create_group(Name=f"{name}-query", Tags={"sim2real": CHECK}, ResourceQuery={
        "Type": "TAG_FILTERS_1_0", "Query": json.dumps(query)})["Group"]["GroupArn"]
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=query_arn), "NotFoundException"))
    pool_arn = rg.create_group(Name=f"{name}-pool", Configuration=_POOL,
                               Tags={"sim2real": CHECK})["Group"]["GroupArn"]
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=pool_arn), "NotFoundException"))
    for arn, suffix in ((query_arn, "query"), (pool_arn, "pool")):
        assert re.fullmatch(rf"arn:aws[a-z-]*:resource-groups:{re.escape(ctx.region)}:{ctx.account}:group/"
                            rf"{re.escape(name)}-{suffix}", arn), f"CreateGroup returned {arn!r}"
    assert rg.get_group(Group=query_arn)["Group"]["GroupArn"] == query_arn, "the query group does not read back"

    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"ImageId": _AMI, "InstanceType": _TYPE},
        TagSpecifications=_spec("launch-template", name))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", lt_id), f"CreateLaunchTemplate returned {lt_id!r}"

    def launch(group_arn: str):
        return lambda: ec2.run_instances(
            MinCount=1, MaxCount=1, SubnetId=subnet, LaunchTemplate={"LaunchTemplateId": lt_id},
            CapacityReservationSpecification={"CapacityReservationTarget": {
                "CapacityReservationResourceGroupArn": group_arn}},
            TagSpecifications=_spec("instance", name))

    try:
        got = _error(launch(query_arn))
    except AssertionError:
        for stray in _launched(ec2, name):
            ctx.on_cleanup(_teardown(lambda i=stray: _terminate(ctx, ec2, i), "InvalidInstanceID.NotFound"))
        raise
    assert got == ("InvalidParameterValue", f"The given resource group arn {query_arn} does not exist."), (
        f"launching against the tag-query group gave {got!r}"
    )
    assert _launched(ec2, name) == [], "the refused launch left an instance behind"

    iid = launch(pool_arn)()["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ctx, ec2, iid), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", iid), f"RunInstances returned {iid!r}"
    inst = _until(lambda: _instance(ec2, iid), lambda i: i is not None and i["State"]["Name"] == "running",
                  "control instance running", _cap(ctx, 300.0), 3.0)
    want = {"CapacityReservationTarget": {"CapacityReservationResourceGroupArn": pool_arn}}
    assert inst["CapacityReservationSpecification"] == want, (
        f"control instance capacity specification is {inst['CapacityReservationSpecification']!r}"
    )
    _terminate(ctx, ec2, iid)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
