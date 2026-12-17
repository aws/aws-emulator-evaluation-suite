"""run-instances-root-mapping-delete-on-termination-false-keeps-the-root-volume."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-root-mapping-delete-on-termination-false-keeps-the-root-volume"
GROUP = "ebs-lifecycle"
SERVICES = ["ec2"]

_CIDR = "10.93.0.0/16"
_SUBNET_CIDR = "10.93.4.0/24"
_SIZE_TYPE = "t3.micro"
_PUBLIC_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_FLAGGED = "/dev/sdf"    # data volume with DeleteOnTermination True sent explicitly
_DEFAULTED = "/dev/sdg"  # data volume whose mapping omits DeleteOnTermination
_NO_VOLUME = "InvalidVolume.NotFound"


def _marks(name: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]


def _quiet_missing(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _window(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 30.0))


def _poll(probe, accept, *, window_s: float, about: str):
    """Repeat ``probe`` until ``accept`` holds; the first read is immediate, the timeout raises."""
    deadline = time.monotonic() + window_s
    while True:
        got = probe()
        if accept(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {window_s:.0f}s on {about}; last saw {got!r}")
        time.sleep(2)


def _instance(ec2, iid: str) -> dict:
    """The instance's description; a new id DescribeInstances does not list yet reads as pending."""
    try:
        return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return {"InstanceId": iid, "State": {"Name": "pending"}}


def _volume_or_code(ec2, vid: str):
    """The volume's description, or the (code, message) DescribeVolumes refuses it with."""
    try:
        return ec2.describe_volumes(VolumeIds=[vid])["Volumes"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NO_VOLUME:
            raise
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _missing(vid: str) -> tuple[str, str]:
    return _NO_VOLUME, f"The volume '{vid}' does not exist."


def _terminated(ctx, ec2, iid: str) -> None:
    _quiet_missing(lambda: ec2.terminate_instances(InstanceIds=[iid]), "InvalidInstanceID.NotFound")
    _poll(lambda: _instance(ec2, iid)["State"]["Name"], lambda s: s == "terminated",
          window_s=_window(ctx, 420.0), about=f"instance {iid} terminating")


def _delete_kept_volume(ctx, ec2, iid: str, vid: str) -> None:
    """The kept root volume detaches only once its instance is terminated, then it is deleted."""
    _terminated(ctx, ec2, iid)
    _poll(lambda: _volume_or_code(ec2, vid),
          lambda v: isinstance(v, tuple) or (isinstance(v, dict) and v["State"] == "available"),
          window_s=_window(ctx, 300.0), about=f"volume {vid} detaching")
    if isinstance(_volume_or_code(ec2, vid), dict):
        _quiet_missing(lambda: ec2.delete_volume(VolumeId=vid), _NO_VOLUME)


def _delete_group(ec2, gid: str) -> None:
    for k in range(8):
        try:
            ec2.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or k == 7:
                raise
        time.sleep(min(2 * 2 ** k, 30))


def _zone_for(ec2) -> str:
    where = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    usable = sorted(z for z in zones if z in where)
    assert usable, f"no available zone offers {_SIZE_TYPE}; offerings {sorted(where)!r}"
    return usable[0]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A root mapping sent to RunInstances with DeleteOnTermination false keeps the root volume, now
    available, after the instance terminates, while data volumes mapped at launch are deleted with it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-root-volume-delete-on-termination.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rootkeep-")

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _marks(name)}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet_missing(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned id {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=_zone_for(ec2),
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": _marks(name)}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet_missing(lambda: ec2.delete_subnet(SubnetId=subnet),
                                          "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned id {subnet!r}"
    group = ec2.create_security_group(
        GroupName=name, Description="sim2real root volume retention", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _marks(name)}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"CreateSecurityGroup returned id {group!r}"

    ami = ctx.client("ssm").get_parameter(Name=_PUBLIC_AMI)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public AMI parameter gave {ami!r}"
    image = ec2.describe_images(ImageIds=[ami])["Images"][0]
    root_device = image["RootDeviceName"]
    root_snapshot = next(m["Ebs"] for m in image["BlockDeviceMappings"] if m["DeviceName"] == root_device)
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", root_snapshot["SnapshotId"]), (
        f"the AMI root mapping names snapshot {root_snapshot['SnapshotId']!r}")

    iid = ec2.run_instances(
        ImageId=ami, InstanceType=_SIZE_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet, SecurityGroupIds=[group],
        BlockDeviceMappings=[
            {"DeviceName": root_device, "Ebs": {"DeleteOnTermination": False}},
            {"DeviceName": _FLAGGED, "Ebs": {"VolumeSize": 1, "VolumeType": "gp3",
                                             "DeleteOnTermination": True}},
            {"DeviceName": _DEFAULTED, "Ebs": {"VolumeSize": 1, "VolumeType": "gp3"}},
        ],
        TagSpecifications=[{"ResourceType": "instance", "Tags": _marks(name)},
                           {"ResourceType": "volume", "Tags": _marks(name)}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminated(ctx, ec2, iid))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"RunInstances returned id {iid!r}"

    inst = _poll(lambda: _instance(ec2, iid),
                 lambda i: i["State"]["Name"] == "running" and len(i.get("BlockDeviceMappings", [])) == 3,
                 window_s=_window(ctx, 420.0), about=f"{iid} running with three mapped volumes")
    mapped = {m["DeviceName"]: m["Ebs"] for m in inst["BlockDeviceMappings"]}
    assert set(mapped) == {root_device, _FLAGGED, _DEFAULTED}, f"instance maps {sorted(mapped)!r}"
    root_vol = mapped[root_device]["VolumeId"]
    ctx.on_cleanup(lambda: _delete_kept_volume(ctx, ec2, iid, root_vol))
    flagged_vol, defaulted_vol = mapped[_FLAGGED]["VolumeId"], mapped[_DEFAULTED]["VolumeId"]
    for vid in (root_vol, flagged_vol, defaulted_vol):
        assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vid), f"mapping carries volume id {vid!r}"
    observed = {dev: ebs["DeleteOnTermination"] for dev, ebs in mapped.items()}
    assert observed == {root_device: False, _FLAGGED: True, _DEFAULTED: True}, (
        f"DeleteOnTermination per device was {observed!r}")

    ec2.terminate_instances(InstanceIds=[iid])
    _poll(lambda: _instance(ec2, iid)["State"]["Name"], lambda s: s == "terminated",
          window_s=_window(ctx, 420.0), about=f"{iid} terminating")

    kept = _poll(lambda: _volume_or_code(ec2, root_vol),
                 lambda v: isinstance(v, dict) and v["State"] == "available",
                 window_s=_window(ctx, 300.0), about=f"root volume {root_vol} becoming available")
    assert kept.get("Attachments", []) == [], f"kept root volume still lists {kept['Attachments']!r}"
    assert kept["SnapshotId"] == root_snapshot["SnapshotId"], (
        f"kept root volume came from {kept['SnapshotId']!r}, the AMI root is {root_snapshot['SnapshotId']!r}")
    assert {"Key": "sim2real", "Value": CHECK} in kept.get("Tags", []), (
        f"kept root volume lost its launch tags: {kept.get('Tags')!r}")

    for vid, dev in ((flagged_vol, _FLAGGED), (defaulted_vol, _DEFAULTED)):
        end = _poll(lambda v=vid: _volume_or_code(ec2, v), lambda v: isinstance(v, tuple),
                    window_s=_window(ctx, 300.0), about=f"data volume {vid} on {dev} being deleted")
        assert end == _missing(vid), f"data volume {vid} on {dev} answered {end!r}, expected {_missing(vid)!r}"

    ec2.delete_volume(VolumeId=root_vol)
    gone = _poll(lambda: _volume_or_code(ec2, root_vol), lambda v: isinstance(v, tuple),
                 window_s=_window(ctx, 300.0), about=f"kept root volume {root_vol} deleting")
    assert gone == _missing(root_vol), f"the deleted root volume answered {gone!r}, expected {_missing(root_vol)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
