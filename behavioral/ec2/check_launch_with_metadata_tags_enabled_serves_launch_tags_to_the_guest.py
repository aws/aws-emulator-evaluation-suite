"""launch-with-metadata-tags-enabled-serves-launch-tags-to-the-guest."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-with-metadata-tags-enabled-serves-launch-tags-to-the-guest"
GROUP = "instance-metadata"
SERVICES = ["ec2"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_PROBE_KEY = "launch-probe"
_UNSET_KEY = "key-never-set"
_REPORT = re.compile(r"TAGPROBE keys=\[([^\]]*)\] value=\[([^\]]*)\] unset=\[(\d{3})\]")

_GUEST_SCRIPT = """#!/bin/bash
base=http://169.254.169.254/latest
tok=$(curl -s -X PUT "$base/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 600")
hdr="X-aws-ec2-metadata-token: $tok"
for i in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "$hdr" "$base/meta-data/tags/instance")
  [ "$code" = "200" ] && break
  sleep 2
done
keys=$(curl -s -H "$hdr" "$base/meta-data/tags/instance" | tr '\\n' ',')
value=$(curl -s -H "$hdr" "$base/meta-data/tags/instance/__PROBE_KEY__")
unset_code=$(curl -s -o /dev/null -w '%{http_code}' -H "$hdr" "$base/meta-data/tags/instance/__UNSET_KEY__")
for n in 1 2 3; do
  echo "TAGPROBE keys=[$keys] value=[$value] unset=[$unset_code]" > /dev/console
  sleep 5
done
"""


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


def _terminate_and_wait(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )


def _usable_zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_INSTANCE_TYPE!r}; offerings were {sorted(offered)!r}"
    return zones[0]


def _poll(read, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(2)


def _instance(ec2, instance_id: str):
    """The instance, or None while a new id is not yet visible (eventual consistency)."""
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0] if found else None


def _console_report(ec2, instance_id: str):
    out = ec2.get_console_output(InstanceId=instance_id, Latest=True).get("Output") or ""
    found = _REPORT.findall(out)
    return found[-1] if found else None


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """An instance launched with InstanceMetadataTags enabled serves its launch tags at
    tags/instance: the key list equals the API's tag keys, a key's value is the one set at
    launch, and a key never set answers 404.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/work-with-tags-in-IMDS.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-mdtags")
    probe_value = f"v-{uuid.uuid4().hex}"
    base_tags = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.42.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": base_tags}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"unexpected VPC id shape {vpc_id!r}"

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.42.7.0/24", AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": base_tags}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"unexpected subnet id shape {subnet_id!r}"

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]+", ami), f"{_AMI_PARAMETER} resolved to {ami!r}"

    launch_tags = base_tags + [{"Key": _PROBE_KEY, "Value": probe_value}]
    script = _GUEST_SCRIPT.replace("__PROBE_KEY__", _PROBE_KEY).replace("__UNSET_KEY__", _UNSET_KEY)
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        UserData=script,
        MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled",
                         "InstanceMetadataTags": "enabled"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": launch_tags},
                           {"ResourceType": "volume", "Tags": base_tags}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda: _terminate_and_wait(ec2, instance_id), "InvalidInstanceID.NotFound")
    )
    assert re.fullmatch(r"i-[0-9a-f]+", instance_id), f"unexpected instance id shape {instance_id!r}"

    described = _poll(
        lambda: _instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] == "running"
        and i["MetadataOptions"]["State"] == "applied",
        budget_s=600, what="the instance running with its metadata options applied",
    )
    assert described["MetadataOptions"]["InstanceMetadataTags"] == "enabled", (
        f"expected InstanceMetadataTags 'enabled', got {described['MetadataOptions']!r}"
    )
    api_keys = {t["Key"] for t in described["Tags"]}
    assert api_keys == {t["Key"] for t in launch_tags}, (
        f"DescribeInstances reports tag keys {sorted(api_keys)!r}, expected the launch keys"
    )

    keys_csv, value, unset_code = _poll(
        lambda: _console_report(ec2, instance_id), bool,
        budget_s=900, what="the guest's tags/instance report on the console",
    )
    served_keys = {k for k in keys_csv.split(",") if k}
    assert served_keys == api_keys, (
        f"tags/instance listed {sorted(served_keys)!r}, the API reports {sorted(api_keys)!r}"
    )
    assert value == probe_value, (
        f"tags/instance/{_PROBE_KEY} served {value!r}, expected the launch value {probe_value!r}"
    )
    assert unset_code == "404", (
        f"tags/instance/{_UNSET_KEY}, a key never set, answered HTTP {unset_code!r}, expected 404"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
