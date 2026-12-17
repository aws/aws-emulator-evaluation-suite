"""create-instance-connect-endpoint-repeated-client-token-returns-the-same-endpoint."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-instance-connect-endpoint-repeated-client-token-returns-the-same-endpoint"
GROUP = "idempotency"
SERVICES = ["ec2"]


def _delete_retrying(fn, not_found):
    """Delete a network resource, waiting out a dependency that is still detaching."""
    delay = 2.0
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _endpoints_in(ec2, vpc_id):
    """Instance Connect Endpoints in the check's own VPC, as DescribeInstanceConnectEndpoints reads them."""
    found = []
    for page in ec2.get_paginator("describe_instance_connect_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        found.extend(page["InstanceConnectEndpoints"])
    return found


def _settle(ec2, endpoint_id, done, budget_s):
    """Poll one endpoint until its state is in ``done``; an absent endpoint reads as ``None``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            eps = ec2.describe_instance_connect_endpoints(
                InstanceConnectEndpointIds=[endpoint_id])["InstanceConnectEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceConnectEndpointId.NotFound":
                raise
            eps = []
        state = eps[0]["State"] if eps else None
        if state in done:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint stayed {state!r} for {budget_s:.0f} s")
        time.sleep(2)


def _delete_endpoint(ec2, endpoint_id):
    """Delete the endpoint and wait until it is gone, so its network interface leaves the subnet."""
    try:
        ec2.delete_instance_connect_endpoint(InstanceConnectEndpointId=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceConnectEndpointId.NotFound":
            raise
    _settle(ec2, endpoint_id, {"delete-complete", None}, 600)


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateInstanceConnectEndpoint repeated with one ClientToken and identical parameters returns
    the same endpoint and makes no second one; the token reused with other parameters is refused.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eice-")

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_retrying(lambda: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"])
    assert zones, "the region lists no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0], TagSpecifications=spec("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _delete_retrying(
        lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real endpoint group", VpcId=vpc_id, TagSpecifications=spec("security-group")
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _delete_retrying(
        lambda: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))

    token = str(uuid.uuid4())
    params = dict(SubnetId=subnet_id, SecurityGroupIds=[sg_id], ClientToken=token,
                  TagSpecifications=spec("instance-connect-endpoint"))

    first = ec2.create_instance_connect_endpoint(**params)
    endpoint_id = first["InstanceConnectEndpoint"]["InstanceConnectEndpointId"]
    ctx.on_cleanup(lambda e=endpoint_id: _delete_endpoint(ec2, e))
    assert re.fullmatch(r"eice-[0-9a-f]{17}", endpoint_id), f"unexpected endpoint id shape {endpoint_id!r}"
    assert first.get("ClientToken") == token, "the create did not echo the ClientToken it was sent"

    second = ec2.create_instance_connect_endpoint(**params)
    repeat_id = second["InstanceConnectEndpoint"]["InstanceConnectEndpointId"]
    if repeat_id != endpoint_id:
        ctx.on_cleanup(lambda e=repeat_id: _delete_endpoint(ec2, e))
    assert repeat_id == endpoint_id, "the repeated create with the same ClientToken returned another endpoint"
    assert second.get("ClientToken") == token, "the repeated create did not echo the ClientToken"

    state = _settle(ec2, endpoint_id, {"create-complete", "create-failed"}, 900)
    assert state == "create-complete", f"the endpoint settled in {state!r}"
    mine = _endpoints_in(ec2, vpc_id)
    assert [e["InstanceConnectEndpointId"] for e in mine] == [endpoint_id], (
        f"the VPC holds {len(mine)} endpoints after two creates with one token"
    )
    assert mine[0]["SubnetId"] == subnet_id and mine[0]["SecurityGroupIds"] == [sg_id], (
        f"the endpoint reads subnet match {mine[0]['SubnetId'] == subnet_id}, "
        f"{len(mine[0]['SecurityGroupIds'])} security group(s)"
    )

    def reuse_token():
        got = ec2.create_instance_connect_endpoint(**params, PreserveClientIp=True)
        extra = got["InstanceConnectEndpoint"]["InstanceConnectEndpointId"]
        if extra != endpoint_id:
            ctx.on_cleanup(lambda e=extra: _delete_endpoint(ec2, e))
        return got

    code, message = _refusal(reuse_token)
    assert (code, message) == ("IdempotentParameterMismatch",
                               "The specified client token is invalid. Generate a new token, and retry your request."), (
        f"the token reused with PreserveClientIp gave {code!r}: {message!r}"
    )
    after = [e["InstanceConnectEndpointId"] for e in _endpoints_in(ec2, vpc_id)]
    assert after == [endpoint_id], f"after the refused create the VPC holds {len(after)} endpoints"

    _delete_endpoint(ec2, endpoint_id)
    left = [e for e in _endpoints_in(ec2, vpc_id) if e["State"] != "delete-complete"]
    assert left == [], f"{len(left)} endpoint(s) remain in the VPC after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
