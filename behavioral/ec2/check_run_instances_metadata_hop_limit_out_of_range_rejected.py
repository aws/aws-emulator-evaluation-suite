"""run-instances-metadata-hop-limit-out-of-range-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'run-instances-metadata-hop-limit-out-of-range-rejected'
GROUP = 'instance-metadata'
SERVICES = ['ec2']

_TYPE = "t3.nano"
_AMI_PARAM = "/aws/service/debian/release/12/latest/amd64"
_HOP_MAX = 64


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(kind: str, value: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": value},
                                            {"Key": "Name", "Value": value}]}]


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it is a string fully matching ``pattern``; otherwise fail naming ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not shaped like {pattern}: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 'n/a'}"
    )
    return value


def _terminate_all(ctx, ec2, instance_ids: list) -> None:
    ec2.terminate_instances(InstanceIds=instance_ids)
    left = ctx.time_left()
    end = time.monotonic() + (600.0 if left is None else max(5.0, min(600.0, left - 30.0)))
    while True:
        rows = ec2.describe_instances(InstanceIds=instance_ids)["Reservations"]
        live = [i["InstanceId"] for r in rows for i in r["Instances"]
                if i["State"]["Name"] != "terminated"]
        if not live:
            return
        if time.monotonic() > end:
            raise AssertionError(f"{len(live)} instance(s) still not terminated")
        time.sleep(2)


def _launch_refusal(ctx, ec2, launch: dict, hops: int) -> tuple[str, str]:
    """(code, message) RunInstances answers for ``hops``; an accepted launch is torn down and raises."""
    try:
        result = ec2.run_instances(MetadataOptions={"HttpPutResponseHopLimit": hops}, **launch)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ids = [i["InstanceId"] for i in result["Instances"]]
    ctx.on_cleanup(_teardown(lambda: _terminate_all(ctx, ec2, ids), "InvalidInstanceID.NotFound"))
    raise AssertionError(f"RunInstances accepted HttpPutResponseHopLimit={hops}: launched {len(ids)}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances refuses a MetadataOptions hop limit one past either end of 1..64 with
    InvalidParameterValue and launches nothing, while the same request at 1 and at 64 passes a
    dry run.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceMetadataOptionsRequest.html
    """
    ec2 = ctx.client("ec2")
    tag_value = ctx.unique_name("sim2real-hoprange-")
    image_id = _shaped(ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"],
                       r"ami-[0-9a-f]{8,17}", f"the image id parameter {_AMI_PARAM} holds")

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

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16",
                            TagSpecifications=_tags("vpc", tag_value))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the VpcId CreateVpc returned")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.73.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_tags("subnet", tag_value))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "the SubnetId CreateSubnet returned")

    launch = {"ImageId": image_id, "InstanceType": _TYPE, "MinCount": 1, "MaxCount": 1,
              "SubnetId": subnet_id, "TagSpecifications": _tags("instance", tag_value)}

    # Positive controls: the legal neighbours at both ends of the range would launch.
    for edge in (1, _HOP_MAX):
        try:
            ec2.run_instances(DryRun=True, MetadataOptions={"HttpPutResponseHopLimit": edge},
                              **launch)
        except ClientError as exc:
            control = exc.response["Error"]["Code"]
        else:
            raise AssertionError("a DryRun RunInstances returned a success, not DryRunOperation")
        assert control == "DryRunOperation", (
            f"a dry run with HttpPutResponseHopLimit={edge} answered {control!r}, "
            f"expected DryRunOperation"
        )

    for hops in (_HOP_MAX + 1, 0):
        got = _launch_refusal(ctx, ec2, launch, hops)
        assert got == ("InvalidParameterValue",
                       f"A value of '{hops}' is not valid for HttpPutResponseHopLimit. "
                       f"Specify a value between 1 and {_HOP_MAX} and try again."), (
            f"RunInstances with HttpPutResponseHopLimit={hops} answered {got!r}"
        )

    rows = ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real", "Values": [tag_value]}]
    )["Reservations"]
    launched = [i["InstanceId"] for r in rows for i in r["Instances"]]
    assert launched == [], f"{len(launched)} instance(s) exist under this run's tag after refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
