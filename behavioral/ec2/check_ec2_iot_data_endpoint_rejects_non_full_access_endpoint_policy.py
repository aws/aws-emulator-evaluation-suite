"""ec2-iot-data-endpoint-rejects-non-full-access-endpoint-policy."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2-iot-data-endpoint-rejects-non-full-access-endpoint-policy"
GROUP = "vpc-endpoint-validation"
SERVICES = ["ec2"]

_AVAILABLE_POLL_S = 240.0
_TEARDOWN_POLL_S = 240.0
#: A narrowing endpoint policy. Any document that is not full access is refused for iot.data.
_NARROW_POLICY = json.dumps({
    "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": ["iot:Publish"], "Resource": "*",
    }],
})


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """iot.data's endpoint keeps the full-access default PolicyDocument although the service
    declares VpcEndpointPolicySupported=false, and ModifyVpcEndpoint refuses to narrow it, leaving
    the stored policy and an unrelated modification of the same endpoint unaffected.
    """
    ec2 = ctx.client("ec2")
    service = f"com.amazonaws.{ctx.region}.iot.data"
    estate = _estate(ctx, ec2, service)

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=estate["vpc"], ServiceName=service,
        SubnetIds=[estate["subnet"]], SecurityGroupIds=[estate["sg"]],
        PrivateDnsEnabled=False, IpAddressType="ipv4",
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": estate["tags"]}],
    )["VpcEndpoint"]["VpcEndpointId"]

    described = _poll_available(ec2, endpoint_id)
    assert described["State"] == "available", (
        f"{endpoint_id} did not reach 'available' within {_AVAILABLE_POLL_S}s; State is "
        f"{described['State']!r}"
    )
    before = json.loads(described["PolicyDocument"])
    assert before["Statement"] == [{
        "Action": "*", "Effect": "Allow", "Principal": "*", "Resource": "*",
    }], (
        f"a service that does not support endpoint policies still exposes the full-access default; "
        f"{endpoint_id} reports PolicyDocument {described['PolicyDocument']!r}"
    )

    # Break exactly one thing: try to narrow the policy the endpoint already carries.
    got = _error(lambda: ec2.modify_vpc_endpoint(
        VpcEndpointId=endpoint_id, PolicyDocument=_NARROW_POLICY
    ))
    expected = ("InvalidParameter", f"Service {service} only supports the full-access endpoint policy.")
    assert got == expected, (
        f"ModifyVpcEndpoint with a narrowing PolicyDocument on {service} raised {got!r}, expected "
        f"{expected!r} — the service supports only the full-access endpoint policy"
    )

    # The effect is absent: the refused modification did not change the stored document.
    after = json.loads(
        ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]["PolicyDocument"]
    )
    assert after == before, (
        f"the refused ModifyVpcEndpoint changed the endpoint policy; it is now {after!r}, it was "
        f"{before!r}"
    )

    # The positive control: the SAME endpoint accepts an unrelated modification, so the refusal above
    # is about the policy document and not about the endpoint being immutable or still settling.
    second_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-iotvpce-"), VpcId=estate["vpc"],
        Description="sim2real: control group for an endpoint modification",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": estate["tags"]}],
    )["GroupId"]
    ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id, AddSecurityGroupIds=[second_sg])
    groups = sorted(
        g["GroupId"] for g in
        ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]["Groups"]
    )
    assert groups == sorted([estate["sg"], second_sg]), (
        f"the control modification did not take effect: {endpoint_id} reports security groups "
        f"{groups!r}, expected {sorted([estate['sg'], second_sg])!r} — with the control failing, the "
        f"policy refusal above proves nothing"
    )


def _poll_available(ec2, endpoint_id: str) -> dict:
    """Poll DescribeVpcEndpoints until the endpoint leaves 'pending'."""
    deadline = time.monotonic() + _AVAILABLE_POLL_S
    described = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
    while described["State"] == "pending" and time.monotonic() < deadline:
        time.sleep(5.0)
        described = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
    return described


def _estate(ctx, ec2, service_name: str) -> dict:
    """A VPC, one subnet in an AZ the service offers, and a 443-from-VPC security group.

    Cleanups are registered immediately after each create, so LIFO tears down endpoint -> sg ->
    subnet -> vpc, which is the only order the ENI dependencies allow.
    """
    tags_ = [{"Key": "Name", "Value": "sim2real-scn-iotvpce"},
             {"Key": "sim2real", "Value": "streaming-and-iot"}]
    cidr = "10.43.0.0/16"
    vpc = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": tags_}]
    )["Vpc"]["VpcId"]
    # ONE teardown for the whole VPC, registered immediately after the create it undoes. It
    # DISCOVERS every endpoint, security group and subnet under the VPC, so nothing created later
    # needs a registration of its own — and must not have one, because LIFO would then run it first.
    ctx.on_cleanup(lambda: _teardown_vpc(ctx, vpc))

    # Derive the AZ from the intersection of the zones the SERVICE offers and the zones that are
    # available: an interface endpoint service is not present in every zone, and a hardcoded zone
    # name is a per-account alias for a different physical zone in the next account.
    offered = set(ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-name", "Values": [service_name]}]
    )["ServiceDetails"][0]["AvailabilityZones"])
    usable = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"] if z["ZoneName"] in offered
    )
    assert usable, (
        f"no available availability zone offers {service_name!r}; offered zones were "
        f"{sorted(offered)!r}"
    )
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.43.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}],
    )["Subnet"]["SubnetId"]
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-iotvpce-"), VpcId=vpc,
        Description="sim2real: HTTPS from inside the VPC to an interface endpoint",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags_}],
    )["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": cidr, "Description": "HTTPS from VPC"}],
    }])
    return {"vpc": vpc, "subnet": subnet, "sg": sg, "az": usable[0], "cidr": cidr, "tags": tags_}


def _teardown_vpc(ctx, vpc: str) -> None:
    """Delete everything under the VPC, then the VPC. A failed delete raises.

    The order is forced by the ENI dependency and is why this is ONE function rather than a cleanup
    per resource: an interface endpoint holds an ENI in the subnet and references the security groups,
    so the endpoints go first and their ENIs' disappearance is WAITED for; only then can the
    non-default security groups, the subnets and finally the VPC go. Per-resource registrations pop
    in LIFO order — newest first — which is exactly the wrong order here: a security group added to
    an endpoint after the endpoint was created would pop first and strand both the group and the VPC.
    """
    ec2 = ctx.client("ec2")
    in_vpc = [{"Name": "vpc-id", "Values": [vpc]}]
    endpoints = [e["VpcEndpointId"]
                 for e in ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]]
    if endpoints:
        ec2.delete_vpc_endpoints(VpcEndpointIds=endpoints)
    deadline = time.monotonic() + _TEARDOWN_POLL_S
    while True:
        left = ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]
        enis = ec2.describe_network_interfaces(Filters=in_vpc)["NetworkInterfaces"]
        if not [e for e in left if e.get("State") != "deleted"] and not enis:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"endpoints or ENIs in {vpc} were still present after {_TEARDOWN_POLL_S}s"
            )
        time.sleep(5.0)
    for group in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]:
        if group["GroupName"] != "default":
            _retry_delete(lambda gid=group["GroupId"]: ec2.delete_security_group(GroupId=gid),
                          "InvalidGroup.NotFound")
    for subnet in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
        _retry_delete(lambda sid=subnet["SubnetId"]: ec2.delete_subnet(SubnetId=sid),
                      "InvalidSubnetID.NotFound")
    _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound")


def _retry_delete(fn, *not_found: str) -> None:
    """Retry a VPC-scoped delete past a transient dependency error; re-raise past the deadline,
    and treat the resource's own not-found codes as already gone."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _TEARDOWN_POLL_S
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            if time.monotonic() > deadline:
                raise
            time.sleep(5.0)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises if the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
