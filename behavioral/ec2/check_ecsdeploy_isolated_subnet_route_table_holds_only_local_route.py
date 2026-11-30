"""ecsdeploy-isolated-subnet-route-table-holds-only-local-route."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-isolated-subnet-route-table-holds-only-local-route"
GROUP = "config-round-trip"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An isolated subnet's explicit route table holds exactly the implicit local route.

    The main table likewise holds only local, MapPublicIpOnLaunch is false, and no IGW is attached.
    """
    ec2 = ctx.client("ec2")
    cidr = "10.107.0.0/16"
    vpc = _vpc(ctx, ec2, cidr)
    (az,) = _azs(ec2, 1)
    subnet, rt = _isolated_subnet(ctx, ec2, vpc, "10.107.0.0/19", az)

    tables = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["RouteTables"]
    assert [t["RouteTableId"] for t in tables] == [rt], (
        f"the subnet must resolve to its explicit table {rt!r}; got {[t['RouteTableId'] for t in tables]!r}")
    assoc = [a for a in tables[0]["Associations"] if a.get("SubnetId") == subnet]
    assert len(assoc) == 1 and assoc[0]["Main"] is False, f"explicit association {assoc!r}"
    routes = [(r.get("DestinationCidrBlock"), r.get("GatewayId"), r.get("Origin"), r.get("State"))
              for r in tables[0]["Routes"]]
    assert routes == [(cidr, "local", "CreateRouteTable", "active")], (
        f"an isolated table holds only the local route; got {routes!r}")

    main = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                              {"Name": "association.main", "Values": ["true"]}])["RouteTables"]
    assert len(main) == 1 and main[0]["RouteTableId"] != rt, f"the VPC's main table {main!r}"
    main_routes = [(r.get("DestinationCidrBlock"), r.get("GatewayId")) for r in main[0]["Routes"]]
    assert main_routes == [(cidr, "local")], f"the main table holds only local; got {main_routes!r}"

    sub = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]
    assert (sub["MapPublicIpOnLaunch"], sub["VpcId"], sub["CidrBlock"]) == (False, vpc, "10.107.0.0/19"), (
        f"subnet {sub['MapPublicIpOnLaunch']!r}/{sub['VpcId']!r}/{sub['CidrBlock']!r}")
    igws = ec2.describe_internet_gateways(
        Filters=[{"Name": "attachment.vpc-id", "Values": [vpc]}])["InternetGateways"]
    assert igws == [], f"no internet gateway is attached to an isolated VPC; got {igws!r}"


def _teardown(fn, what: str, *, timeout_s: float = 600.0) -> None:
    """Run one teardown delete, retrying a still-draining dependency; NotFound counts as done."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(10.0)


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag specification applied at create time."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ecsdeploy"}, {"Key": "Name", "Value": name}]}]


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-ecsdeploy-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _azs(ec2, n: int) -> list[str]:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region must offer {n} availability zones; got {zones!r}"
    return zones[:n]


def _isolated_subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> tuple[str, str]:
    """A PRIVATE_ISOLATED subnet as CDK builds one: its own route table, no default route."""
    name = ctx.unique_name("sim2real-ecsdeploy-sn-")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}"))
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tagspec("route-table", name))
    rt_id = rt["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                                     f"route table {rt_id}"))
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                                     f"association {assoc}"))
    return subnet, rt_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
