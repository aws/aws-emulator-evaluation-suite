"""vpc-origin-endpoint-config-non-default-members-read-back."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-origin-endpoint-config-non-default-members-read-back"
GROUP = "representation"
SERVICES = ["cloudfront"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _instance_arn(ctx) -> str:
    """An instance with no public address and no inbound rule, in the run's network."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}]
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE}: {net.availability_zones!r} vs {sorted(offered)!r}"

    name = ctx.unique_name("sim2real-vpcoe-")
    tag_spec = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real vpc origin endpoint, no inbound rules",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_spec}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))

    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    instance_id = ec2.run_instances(
        ImageId=image,
        InstanceType=_INSTANCE_TYPE,
        MinCount=1,
        MaxCount=1,
        NetworkInterfaces=[
            {
                "DeviceIndex": 0,
                "SubnetId": net.subnets[zones[0]],
                "Groups": [sg_id],
                "AssociatePublicIpAddress": False,
            }
        ],
        TagSpecifications=[{"ResourceType": "instance", "Tags": tag_spec}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    return f"arn:aws:ec2:{ctx.region}:{ctx.account}:instance/{instance_id}"


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _delete_vpc_origin(cf, origin_id: str, budget_s: float = 1500.0) -> None:
    """Wait out Deploying, delete with the current ETag, then poll until the origin is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = cf.get_vpc_origin(Id=origin_id)
        except ClientError as exc:
            if _code(exc) == "EntityNotFound":
                return
            raise
        status = got["VpcOrigin"]["Status"]
        if status == "Deployed":
            try:
                cf.delete_vpc_origin(Id=origin_id, IfMatch=got["ETag"])
            except ClientError as exc:
                if _code(exc) == "EntityNotFound":
                    return
                if _code(exc) not in ("IllegalUpdate", "PreconditionFailed"):
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"VPC origin still present in status {status!r} after {budget_s}s")
        time.sleep(2.0 if status == "Deployed" else 10.0)  # poll-interval: deploys take minutes


def _summaries(cf, origin_id: str) -> list:
    found, marker = [], None
    while True:
        page = cf.list_vpc_origins(**({"Marker": marker} if marker else {}))["VpcOriginList"]
        found += [s for s in page.get("Items", []) if s["Id"] == origin_id]
        marker = page.get("NextMarker")
        if not marker:
            return found


def _listed(cf, origin_id: str, attempts: int = 10) -> list:
    """ListVpcOrigins entries for the origin, read until it appears or the attempts run out."""
    found = []
    for attempt in range(attempts):
        found = _summaries(cf, origin_id)
        if found:
            return found
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC origin created with non-default ports, protocol policy and TLS protocols reads back
    through GetVpcOrigin and ListVpcOrigins with each endpoint member as it was created.
    """
    cf = ctx.client("cloudfront")
    endpoint_arn = _instance_arn(ctx)

    name = ctx.unique_name("sim2real-vpcoe-")
    sent = {
        "Name": name,
        "Arn": endpoint_arn,
        "HTTPPort": 8080,
        "HTTPSPort": 8443,
        "OriginProtocolPolicy": "match-viewer",
        "OriginSslProtocols": {"Quantity": 2, "Items": ["TLSv1.1", "TLSv1.2"]},
        "IpAddressType": "ipv4",
    }
    created = cf.create_vpc_origin(
        VpcOriginEndpointConfig=sent, Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]}
    )
    origin_id = created["VpcOrigin"]["Id"]
    ctx.on_cleanup(lambda: _delete_vpc_origin(cf, origin_id), holds_earlier=True)

    got = cf.get_vpc_origin(Id=origin_id)
    origin = got["VpcOrigin"]
    assert origin["Id"] == origin_id, f"GetVpcOrigin returned Id {origin['Id']!r}, expected {origin_id!r}"
    cfg = origin["VpcOriginEndpointConfig"]
    for member in ("Name", "Arn", "HTTPPort", "HTTPSPort", "OriginProtocolPolicy", "IpAddressType"):
        assert cfg.get(member) == sent[member], (
            f"GetVpcOrigin {member} is {cfg.get(member)!r}, the create sent {sent[member]!r}"
        )
    ssl = cfg["OriginSslProtocols"]
    assert ssl["Quantity"] == 2 and sorted(ssl["Items"]) == ["TLSv1.1", "TLSv1.2"], (
        f"GetVpcOrigin OriginSslProtocols {ssl!r}, the create sent TLSv1.1 and TLSv1.2"
    )
    assert origin["Arn"].endswith(f":vpcorigin/{origin_id}"), (
        f"VPC origin Arn {origin['Arn']!r} does not end with vpcorigin/{origin_id}"
    )

    summaries = _listed(cf, origin_id)
    assert len(summaries) == 1, f"ListVpcOrigins lists the origin {len(summaries)} times"
    assert summaries[0]["Name"] == name, f"ListVpcOrigins Name {summaries[0]['Name']!r}, expected {name!r}"
    assert summaries[0]["OriginEndpointArn"] == endpoint_arn, (
        f"ListVpcOrigins OriginEndpointArn {summaries[0]['OriginEndpointArn']!r}, expected the instance ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
