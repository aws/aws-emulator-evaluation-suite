"""m6idn-4xlarge-ena-queue-sum-above-the-card-pool-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6idn-4xlarge-ena-queue-sum-above-the-card-pool-rejected"
GROUP = "limits"
SERVICES = ["ec2"]

# large-instance: only dry-run launches are sent; no instance of this type is started
_TYPE = "m6idn.4xlarge"
_CIDR = "10.65.0.0/24"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) AWS refuses ``fn`` with; a call that goes through raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _deleter(undo, missing: str):
    """Cleanup where only ``missing`` means the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return call


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Request validation only: an m6idn.4xlarge dry-run launch whose four interfaces of 16 ENA
    queues fill card 0's pool of 64 answers DryRunOperation, while a fifth interface asking 1 more
    queue is refused with InvalidParameterValue.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html"""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enapool-")

    info = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"]
    card = next(c for c in info["NetworkCards"] if c["NetworkCardIndex"] == 0)
    limits = (card.get("MaximumEnaQueueCountPerInterface"), card.get("MaximumEnaQueueCount"),
              card.get("MaximumNetworkInterfaces"))
    assert limits == (16, 64, 8), (
        f"{_TYPE} card 0 publishes (per-interface max, pool, interfaces) {limits!r}, want (16, 64, 8)")
    per_nic, pool = limits[0], limits[1]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_deleter(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_CIDR, AvailabilityZone=zones[0],
                               TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_deleter(lambda: ec2.delete_subnet(SubnetId=subnet),
                            "InvalidSubnetID.NotFound"))
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    def dry(counts: list[int]):
        nics = [{"DeviceIndex": i, "SubnetId": subnet, "EnaQueueCount": q}
                for i, q in enumerate(counts)]
        return lambda: ec2.run_instances(
            DryRun=True, ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=nics, TagSpecifications=_tagged("instance", name))

    full = [per_nic] * (pool // per_nic)
    assert sum(full) == pool, f"interfaces {full!r} do not sum to the pool {pool}"
    fits = _refusal(dry(full))
    assert fits == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"a dry-run launch with interface queues {full!r} (sum {pool}) answered {fits!r}")

    overflow = full + [1]
    refused = _refusal(dry(overflow))
    assert refused == ("InvalidParameterValue",
                       "The sum of ENA queue counts for all interfaces on network card 0 exceeds "
                       f"the maximum allowed value of {pool}"), (
        f"a dry-run launch with interface queues {overflow!r} (sum {pool + 1}) answered {refused!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
