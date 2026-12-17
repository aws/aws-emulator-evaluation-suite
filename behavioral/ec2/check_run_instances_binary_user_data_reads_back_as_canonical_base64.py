"""run-instances-binary-user-data-reads-back-as-canonical-base64."""
from __future__ import annotations

import base64
import gzip
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-binary-user-data-reads-back-as-canonical-base64"
GROUP = "instance-attributes"
SERVICES = ["ec2"]

_NET = "10.41.0.0/16"
_SUBNET = "10.41.8.0/24"
_TYPE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# A gzip body carries bytes above 0x7f, so a text-only store or a double encoding cannot match it.
_SCRIPT = b"#cloud-config\nwrite_files: []\n"
_PAYLOAD = gzip.compress(_SCRIPT, mtime=0)
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _labels(name: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]


def _gone_ok(fn, *codes: str) -> None:
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _wait_for(read, done, *, limit_s: float, what: str):
    """Read until ``done(value)``; the first read happens at once and the wait raises on timeout."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"timed out after {limit_s:.0f}s waiting for {what}; last read {value!r}")
        time.sleep(2)


def _limit(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _zone(ec2) -> str:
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
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return zones[0]


def _instance_state(ec2, iid: str) -> str:
    try:
        found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return "pending"  # a new id can lag behind RunInstances
    return found[0]["Instances"][0]["State"]["Name"]


def _stop_instance(ctx, ec2, iid: str) -> None:
    """Terminate the instance and wait until it is terminated, so its interface releases the group."""
    _gone_ok(lambda: ec2.terminate_instances(InstanceIds=[iid]), "InvalidInstanceID.NotFound")
    _wait_for(lambda: _instance_state(ec2, iid), lambda s: s == "terminated",
              limit_s=_limit(ctx, 420.0), what=f"instance {iid} to terminate")


def _drop_group(ec2, gid: str) -> None:
    """Delete the group, waiting out the interface release that follows a termination."""
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UserData sent as raw bytes on RunInstances reads back through DescribeInstanceAttribute as the
    canonical base64 of exactly those bytes, so a binary (gzip) body survives without re-encoding.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-udb64-")

    vpc = ec2.create_vpc(
        CidrBlock=_NET, TagSpecifications=[{"ResourceType": "vpc", "Tags": _labels(name)}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned id {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_SUBNET, AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _labels(name)}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet),
                                    "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned id {subnet!r}"
    group = ec2.create_security_group(
        GroupName=name, Description="sim2real user data encoding", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _labels(name)}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _drop_group(ec2, group))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"CreateSecurityGroup returned id {group!r}"

    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"public AMI parameter resolved to {image!r}"

    assert any(b > 0x7F for b in _PAYLOAD), "the payload must hold non-ASCII bytes"
    launched = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet, SecurityGroupIds=[group], UserData=_PAYLOAD,
        TagSpecifications=[{"ResourceType": "instance", "Tags": _labels(name)},
                           {"ResourceType": "volume", "Tags": _labels(name)}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _stop_instance(ctx, ec2, launched))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", launched), f"RunInstances returned instance id {launched!r}"

    def _user_data():
        try:
            got = ec2.describe_instance_attribute(InstanceId=launched, Attribute="userData")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            return None
        return got.get("UserData", {}).get("Value")

    value = _wait_for(_user_data, lambda v: bool(v), limit_s=_limit(ctx, 180.0),
                      what=f"the userData attribute of {launched}")
    assert isinstance(value, str) and _B64.fullmatch(value), (
        f"userData must be one unbroken base64 string, got {value!r}"
    )
    decoded = base64.b64decode(value, validate=True)
    assert decoded == _PAYLOAD, (
        f"userData decoded to {len(decoded)} bytes {decoded[:24]!r}..., "
        f"expected the {len(_PAYLOAD)} gzip bytes sent {_PAYLOAD[:24]!r}..."
    )
    assert value == base64.b64encode(_PAYLOAD).decode("ascii"), (
        f"userData {value!r} is not the canonical base64 of the bytes sent"
    )
    assert gzip.decompress(decoded) == _SCRIPT, (
        f"the stored bytes no longer inflate to the script sent: {gzip.decompress(decoded)!r}"
    )

    _wait_for(lambda: _instance_state(ec2, launched), lambda s: s == "running",
              limit_s=_limit(ctx, 420.0), what=f"instance {launched} to reach 'running'")
    again = _user_data()
    assert again == value, f"a second read after boot returned {again!r}, the first {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
