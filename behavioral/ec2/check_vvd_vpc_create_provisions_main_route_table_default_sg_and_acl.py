"""vvd-vpc-create-provisions-main-route-table-default-sg-and-acl."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-vpc-create-provisions-main-route-table-default-sg-and-acl"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bare CreateVpc yields a non-default VPC plus the three implicit children AWS provisions:
    a main route table carrying only the local route, a self-referencing `default` security
    group, and a default network ACL, plus DNS defaults (support on, hostnames off) wire cannot see.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-vpc-")
    vpc = _vpc(ctx, ec2, tag)
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    got = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"]
    assert len(got) == 1, f"DescribeVpcs for {vpc!r} returned {len(got)} VPCs"
    v = got[0]
    assert (v["CidrBlock"], v["State"], v["IsDefault"], v["InstanceTenancy"]) == (
        "10.0.0.0/16", "available", False, "default"), (
        f"the VPC reads cidr={v['CidrBlock']!r} state={v['State']!r} "
        f"default={v['IsDefault']!r} tenancy={v['InstanceTenancy']!r}"
    )
    names = [t["Value"] for t in v.get("Tags", []) if t["Key"] == "Name"]
    assert names == [tag], f"the VPC's Name tag reads {names!r}, expected [{tag!r}]"
    assocs = [(a["CidrBlock"], a["CidrBlockState"]["State"]) for a in v["CidrBlockAssociationSet"]]
    assert assocs == [("10.0.0.0/16", "associated")], f"CIDR associations are {assocs!r}"

    dns = ec2.describe_vpc_attribute(VpcId=vpc, Attribute="enableDnsSupport")
    hosts = ec2.describe_vpc_attribute(VpcId=vpc, Attribute="enableDnsHostnames")
    assert (dns["EnableDnsSupport"]["Value"], hosts["EnableDnsHostnames"]["Value"]) == (True, False), (
        f"DNS defaults read support={dns['EnableDnsSupport']!r} hostnames={hosts['EnableDnsHostnames']!r}"
    )

    flt = [{"Name": "vpc-id", "Values": [vpc]}]
    rts = ec2.describe_route_tables(Filters=flt)["RouteTables"]
    assert len(rts) == 1, f"a new VPC should own exactly one route table, it owns {len(rts)}"
    main = [a for a in rts[0]["Associations"] if a.get("Main")]
    assert len(main) == 1, f"the route table's associations are {rts[0]['Associations']!r}"
    routes = [(r.get("DestinationCidrBlock"), r.get("GatewayId"), r.get("State"))
              for r in rts[0]["Routes"]]
    assert routes == [("10.0.0.0/16", "local", "active")], f"the main table's routes are {routes!r}"

    sgs = ec2.describe_security_groups(Filters=flt)["SecurityGroups"]
    assert [g["GroupName"] for g in sgs] == ["default"], (
        f"a new VPC should own only its default group; it owns {[g['GroupName'] for g in sgs]!r}"
    )
    ingress = sgs[0]["IpPermissions"]
    assert len(ingress) == 1, f"the default group's ingress is {ingress!r}"
    peers = [p["GroupId"] for p in ingress[0]["UserIdGroupPairs"]]
    assert (ingress[0]["IpProtocol"], peers, ingress[0]["IpRanges"]) == ("-1", [sgs[0]["GroupId"]], []), (
        f"the default group should admit all traffic from itself only; ingress is {ingress!r}"
    )
    egress = [(p["IpProtocol"], [r["CidrIp"] for r in p["IpRanges"]]) for p in sgs[0]["IpPermissionsEgress"]]
    assert egress == [("-1", ["0.0.0.0/0"])], f"the default group's egress is {egress!r}"

    acls = ec2.describe_network_acls(Filters=flt)["NetworkAcls"]
    assert [a["IsDefault"] for a in acls] == [True], (
        f"a new VPC should own exactly one network ACL, the default; it owns {acls!r}"
    )


# ===== helpers =====
def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``, retried while a dependency drains; a persistent failure raises."""

    def run_undo() -> None:
        deadline = time.monotonic() + 200
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or time.monotonic() > deadline:
                    raise
                time.sleep(5)

    return run_undo


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    return vpc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
