"""describe-instances-hibernation-configured-filter-splits-twins."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-hibernation-configured-filter-splits-twins"
GROUP = "filtering"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value: str, pattern: str, what: str) -> str:
    """``value`` once it matches the id shape ``pattern`` in full; a malformed id fails, naming it."""
    assert re.fullmatch(pattern, value), f"{what} {value!r} does not match {pattern}"
    return value


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _wait_for(read, done, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_with_backoff(fn, not_found: str) -> None:
    """Delete once its dependents have let go: DependencyViolation is retried with backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _ids(ec2, filters: list, instance_ids: list | None = None) -> set:
    kwargs = {"Filters": filters}
    if instance_ids:
        kwargs["InstanceIds"] = instance_ids
    found = set()
    for page in ec2.get_paginator("describe_instances").paginate(**kwargs):
        for reservation in page["Reservations"]:
            found.update(i["InstanceId"] for i in reservation["Instances"])
    return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The hibernation-options.configured filter returns only instances launched with hibernation
    enabled for true, and only the others for false, alone or combined with InstanceIds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-hibf-")
    marker = [{"Name": "tag:sim2real-run", "Values": [name]}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [
            {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-run", "Value": name},
        ]}]

    image_id = _shaped(ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"], r"ami-[0-9a-f]+",
                       "the public AMI parameter's value")
    image = ec2.describe_images(ImageIds=[image_id])["Images"][0]
    root_name = image["RootDeviceName"]
    root_gib = next(m["Ebs"]["VolumeSize"] for m in image["BlockDeviceMappings"] if m["DeviceName"] == root_name)

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _delete_with_backoff(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"),
                             "InvalidVpcID.NotFound"))
    _shaped(vpc, r"vpc-[0-9a-f]+", "CreateVpc returned VpcId")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_with_backoff(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"),
        "InvalidSubnetID.NotFound",
    ))
    _shaped(subnet, r"subnet-[0-9a-f]+", "CreateSubnet returned SubnetId")

    launched = {}
    for configured in (True, False):
        iid = ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
            HibernationOptions={"Configured": configured},
            BlockDeviceMappings=[{"DeviceName": root_name, "Ebs": {
                "Encrypted": True, "VolumeSize": root_gib, "VolumeType": "gp3", "DeleteOnTermination": True,
            }}],
            TagSpecifications=spec("instance") + spec("volume"),
        )["Instances"][0]["InstanceId"]

        def terminate(i=iid):
            ec2.terminate_instances(InstanceIds=[i])
            _wait_for(
                lambda: ec2.describe_instances(InstanceIds=[i])["Reservations"][0]["Instances"][0]["State"]["Name"],
                lambda s: s == "terminated", _cap(ctx, 420.0), f"instance {i} terminated",
            )

        ctx.on_cleanup(_teardown(terminate, "InvalidInstanceID.NotFound"))
        _shaped(iid, r"i-[0-9a-f]+", "RunInstances returned InstanceId")
        launched[configured] = iid
    hibernating, plain = launched[True], launched[False]
    both = [hibernating, plain]

    tagged = _wait_for(lambda: _ids(ec2, marker), lambda s: s == set(both), _cap(ctx, 120.0),
                       "both instances listed under the run's tag")
    assert tagged == set(both), f"the run's tag lists {sorted(tagged)!r}"

    on = _wait_for(
        lambda: _ids(ec2, marker + [{"Name": "hibernation-options.configured", "Values": ["true"]}]),
        lambda s: s == {hibernating}, _cap(ctx, 120.0),
        "hibernation-options.configured=true selecting only the instance launched with hibernation",
    )
    off = _wait_for(
        lambda: _ids(ec2, marker + [{"Name": "hibernation-options.configured", "Values": ["false"]}]),
        lambda s: s == {plain}, _cap(ctx, 120.0),
        "hibernation-options.configured=false selecting only the instance launched without it",
    )
    assert on.isdisjoint(off), f"the true and false filters overlap: {sorted(on & off)!r}"

    by_id = _ids(ec2, [{"Name": "hibernation-options.configured", "Values": ["true"]}], both)
    assert by_id == {hibernating}, (
        f"InstanceIds naming both twins with configured=true returned {len(by_id)} instance(s), "
        f"hibernating one included: {hibernating in by_id!r}, plain one included: {plain in by_id!r}"
    )

    seen = {}
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=both):
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                seen[inst["InstanceId"]] = inst.get("HibernationOptions")
    assert seen == {hibernating: {"Configured": True}, plain: {"Configured": False}}, (
        f"the twins report HibernationOptions {list(seen.values())!r} (hibernating first expected True, "
        f"then False); the filter must agree with the field it filters on"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
