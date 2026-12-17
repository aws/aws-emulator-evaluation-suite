"""private-zone-alias-to-load-balancer-lists-lower-cased-dualstack-name."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-zone-alias-to-load-balancer-lists-lower-cased-dualstack-name"
GROUP = "alias-target"
SERVICES = ["elbv2", "route53"]

_PROVISION_BUDGET_S = 900
_CLEANUP_WAIT_S = 600
_ZONE_ID = re.compile(r"^Z[A-Z0-9]{8,31}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{8,17}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, budget_s: float):
    """Poll ``read`` until ``done`` holds, within ``budget_s`` and the check's time left."""
    deadline = time.monotonic() + max(30.0, min(budget_s, (ctx.time_left() or 900.0) - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _network(ctx, ec2) -> list[str]:
    """A VPC of the check's own with one subnet in each of two available zones."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": tag + [{"Key": "Name", "Value": ctx.unique_name("sim2real-vpc-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc), f"CreateVpc returned VPC id {vpc!r}"
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"a load balancer needs two available zones, found {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.61.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assert _SUBNET_ID.match(sid), f"CreateSubnet returned subnet id {sid!r}"
        subnets.append(sid)
    return [vpc, *subnets]


def _delete_load_balancer(ctx, elb, ec2, arn: str, vpc: str) -> None:
    """Delete the load balancer, then wait until it and its interfaces are gone from the VPC."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise

    def gone() -> bool:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    _wait(ctx, gone, bool, f"deletion of load balancer {arn}", _CLEANUP_WAIT_S)
    _wait(ctx, lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"],
        lambda nis: not nis, f"release of the load balancer's interfaces in {vpc}",
        _CLEANUP_WAIT_S)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An A alias in a private zone to 'dualstack.' plus a load balancer's published DNSName and
    CanonicalHostedZoneId lists its target lower-cased, with a trailing dot, in that zone.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    r53 = ctx.client("route53")
    vpc, *subnets = _network(ctx, ec2)

    lb = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-Alb"), Subnets=subnets, Scheme="internal",
        Type="application", IpAddressType="ipv4", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_load_balancer(ctx, elb, ec2, arn, vpc), holds_earlier=True)
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:[0-9]{{12}}:"
        rf"loadbalancer/app/{re.escape(lb['LoadBalancerName'])}/[0-9a-f]{{16}}", arn
    ), f"CreateLoadBalancer returned ARN {arn!r}"
    dns_name, lb_zone = lb["DNSName"], lb["CanonicalHostedZoneId"]
    labels = dns_name.split(".")
    assert re.fullmatch(r"internal-[A-Za-z0-9-]+-[0-9]+", labels[0]) and (
        labels[1:3] == [ctx.region, "elb"]
    ), (
        f"an internal load balancer published DNSName {dns_name!r}"
    )
    assert _ZONE_ID.match(lb_zone), f"the load balancer published zone id {lb_zone!r}"
    # Only a mixed-case published name makes the listed lower-cased form distinguishable.
    assert dns_name != dns_name.lower(), (
        f"the load balancer published DNSName {dns_name!r} in lower case"
    )
    _wait(ctx, lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"],
          lambda s: s["Code"] != "provisioning", "the load balancer leaving provisioning",
          _PROVISION_BUDGET_S)

    zone_name = ctx.unique_name("sim2real-phz-") + ".example.test."
    zone = r53.create_hosted_zone(
        Name=zone_name, CallerReference=str(uuid.uuid4()),
        VPC={"VPCRegion": ctx.region, "VPCId": vpc},
        HostedZoneConfig={"Comment": "alias target listing", "PrivateZone": True},
    )["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone), "NoSuchHostedZone"))
    assert _ZONE_ID.match(zone), f"CreateHostedZone returned zone id {zone!r}"

    record = "app." + zone_name
    alias = {"HostedZoneId": lb_zone, "DNSName": "dualstack." + dns_name,
             "EvaluateTargetHealth": False}
    rrset = {"Name": record, "Type": "A", "AliasTarget": alias}
    r53.change_resource_record_sets(
        HostedZoneId=zone, ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": rrset}]}
    )
    ctx.on_cleanup(_teardown(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone,
        ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rrset}]},
    ), "InvalidChangeBatch"))

    listed = [
        rr for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone)
        for rr in page["ResourceRecordSets"]
    ]
    types = sorted((rr["Name"], rr["Type"]) for rr in listed)
    assert types == sorted([(zone_name, "NS"), (zone_name, "SOA"), (record, "A")]), (
        f"the private zone should hold its NS, SOA and the one alias, listed {types!r}"
    )
    target = next(rr for rr in listed if rr["Type"] == "A")
    want = {"HostedZoneId": lb_zone, "DNSName": "dualstack." + dns_name.lower() + ".",
            "EvaluateTargetHealth": False}
    assert target.get("AliasTarget") == want, (
        f"the alias target should list as {want!r}, got {target.get('AliasTarget')!r}"
    )
    assert "TTL" not in target and "ResourceRecords" not in target, (
        f"an alias record carries no TTL or values, listed {target!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
