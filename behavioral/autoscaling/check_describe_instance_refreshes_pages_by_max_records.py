"""describe-instance-refreshes-pages-by-max-records."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instance-refreshes-pages-by-max-records"
GROUP = "pagination"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TAG_KEY = "check"
_REFRESH_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _poll(ctx, read, done, what, *, floor_s=30.0, cap_s=420.0):
    """Read until ``done(value)``; a wait that runs out raises with the last value."""
    deadline = time.monotonic() + max(floor_s, min(cap_s, ctx.time_left() - 60))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceRefreshes with MaxRecords=1 over a group's two finished refreshes returns one
    per page and a NextToken that, passed back, yields the other, each once, ending without a token.
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = [{"Key": _TAG_KEY, "Value": CHECK}, {"Key": "Name", "Value": ctx.unique_name()}]
    held = {"group": None}

    def _network_teardown(undo, kind):
        def _go():
            if held["group"] is not None:
                raise AssertionError(
                    f"{kind} left in place: Auto Scaling group {held['group']} was not confirmed gone"
                )
            pause = 2.0
            for _ in range(10):
                try:
                    undo()
                    return
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code.endswith(".NotFound"):
                        return
                    if code != "DependencyViolation":
                        raise
                time.sleep(pause)
                pause = min(pause * 2, 30.0)
            raise AssertionError(f"{kind} still has dependents after 10 deletes")
        return _go

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.67.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "VPC"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.67.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "subnet"))

    template = ctx.unique_name("sim2real-pgr-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"],
            "InstanceType": _TYPE,
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": label}],
    )
    ctx.on_cleanup(lambda n=template: ec2.delete_launch_template(LaunchTemplateName=n))

    group = ctx.unique_name("sim2real-pgr-asg-")
    held["group"] = group
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": _TAG_KEY, "Value": CHECK, "PropagateAtLaunch": True}],
    )

    def _drop_group(n=group):
        try:
            asc.delete_auto_scaling_group(AutoScalingGroupName=n, ForceDelete=True)
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "ValidationError" and "not found" in err["Message"]):
                raise
        _poll(ctx, lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[n])[
            "AutoScalingGroups"], lambda gs: not gs, f"deletion of group {n}", floor_s=300, cap_s=900)
        _poll(ctx, lambda: [
            i["InstanceId"]
            for r in ec2.describe_instances(Filters=[
                {"Name": "tag:aws:autoscaling:groupName", "Values": [n]},
                {"Name": "instance-state-name",
                 "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
            ])["Reservations"] for i in r["Instances"]
        ], lambda live: not live, f"termination of the instances of group {n}", floor_s=300, cap_s=900)
        held["group"] = None

    ctx.on_cleanup(_drop_group)

    started = []
    for _ in range(2):
        refresh_id = asc.start_instance_refresh(AutoScalingGroupName=group)["InstanceRefreshId"]
        assert _REFRESH_ID.match(refresh_id), f"refresh id has an unexpected shape: {refresh_id!r}"
        started.append(refresh_id)
        # A group runs one refresh at a time, so the next starts only after this one finished.
        done = _poll(
            ctx,
            lambda r=refresh_id: [
                x["Status"]
                for x in asc.describe_instance_refreshes(
                    AutoScalingGroupName=group, InstanceRefreshIds=[r]
                )["InstanceRefreshes"]
            ],
            lambda st: st == ["Successful"],
            f"refresh {refresh_id} of the empty group reading Successful",
        )
        assert done == ["Successful"], f"refresh {refresh_id} reads {done!r}"

    pages, token = [], None
    for _ in range(4):
        args = {"AutoScalingGroupName": group, "MaxRecords": 1}
        if token is not None:
            args["NextToken"] = token
        page = asc.describe_instance_refreshes(**args)
        token = page.get("NextToken")
        pages.append(([r["InstanceRefreshId"] for r in page["InstanceRefreshes"]], token))
        if token is None:
            break
    assert token is None, f"four pages of MaxRecords=1 still carried a NextToken: {pages!r}"
    assert len(pages[0][0]) == 1 and isinstance(pages[0][1], str) and pages[0][1], (
        f"the first page was not one refresh plus a continuation token: {pages!r}"
    )
    assert all(len(ids) <= 1 for ids, _ in pages), f"a page exceeded MaxRecords=1: {pages!r}"
    seen = [r for ids, _ in pages for r in ids]
    assert sorted(seen) == sorted(started), (
        f"the pages returned {seen!r}, expected each of the two started refreshes once"
    )
    assert len(set(seen)) == len(seen), f"a refresh appeared on two pages: {pages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
