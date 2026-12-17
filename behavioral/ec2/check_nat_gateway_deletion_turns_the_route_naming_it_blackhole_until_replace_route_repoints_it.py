"""nat-gateway-deletion-turns-the-route-naming-it-blackhole-until-replace-route-repoints-it."""
from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nat-gateway-deletion-turns-the-route-naming-it-blackhole-until-replace-route-repoints-it"
GROUP = "nat-gateway"
SERVICES = ["ec2"]

_VPC_CIDR = "10.76.0.0/16"
_PUBLIC_A_CIDR = "10.76.0.0/24"
_PUBLIC_B_CIDR = "10.76.1.0/24"
_PRIVATE_CIDR = "10.76.10.0/24"
#: Deleting a NAT gateway is asynchronous, and so is the route entry's transition to blackhole.
#: Both are polled within a bounded window; the window's size is never itself asserted.
_BLACKHOLE_WINDOW_S = 300


# Only the route table and the gateways are read here; no guest egress is graded.
@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting the NAT gateway a private route table's 0.0.0.0/0 route names, and nothing else,
    leaves the route in place still naming that gateway but in state `blackhole`, while a second
    gateway stays available; ReplaceRoute onto the second gateway makes the route active again."""
    st: dict = {"subnets": [], "rt": [], "eips": [], "nats": []}
    try:
        _build(ctx, st)
        _arms(ctx, st)
    finally:
        _teardown(ctx, st)


# ===== the fixture ==========================================================
def _build(ctx, st) -> None:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-natbh-")
    st["name"] = name

    zones = _usable_zones(ec2, 2)

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags_for(name)}],
    )["Vpc"]["VpcId"]
    st["vpc"] = vpc_id
    _backstop(ctx, lambda: ec2.delete_vpc(VpcId=vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _tags_for(name)}],
    )["InternetGateway"]["InternetGatewayId"]
    st["igw"] = igw_id
    _backstop(ctx, lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)

    public_a = _create_subnet(ctx, ec2, st, _PUBLIC_A_CIDR, zones[0], name + "-public-a")
    public_b = _create_subnet(ctx, ec2, st, _PUBLIC_B_CIDR, zones[1], name + "-public-b")
    private_subnet = _create_subnet(ctx, ec2, st, _PRIVATE_CIDR, zones[0], name + "-private")

    st["public_rt"] = _create_route_table(ctx, ec2, st, public_a, name + "-public-rt")
    _associate(ctx, ec2, st, st["public_rt"], public_b)
    ec2.create_route(RouteTableId=st["public_rt"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw_id)
    st["private_rt"] = _create_route_table(ctx, ec2, st, private_subnet, name + "-private-rt")

    pending = []
    for label, subnet in (("a", public_a), ("b", public_b)):
        alloc = ec2.allocate_address(
            Domain="vpc",
            TagSpecifications=[{"ResourceType": "elastic-ip",
                                "Tags": _tags_for(f"{name}-eip-{label}")}],
        )
        st["eips"].append(alloc["AllocationId"])
        _backstop(ctx, lambda a=alloc["AllocationId"]: ec2.release_address(AllocationId=a))
        st[f"eip_{label}"] = alloc["PublicIp"]
        nat_id = ec2.create_nat_gateway(
            SubnetId=subnet, AllocationId=alloc["AllocationId"], ConnectivityType="public",
            TagSpecifications=[{"ResourceType": "natgateway",
                                "Tags": _tags_for(f"{name}-nat-{label}")}],
        )["NatGateway"]["NatGatewayId"]
        st["nats"].append(nat_id)
        st[f"nat_{label}"] = nat_id
        _backstop(ctx, lambda n=nat_id: ec2.delete_nat_gateway(NatGatewayId=n))
        pending.append((label, nat_id, alloc["PublicIp"]))

    for label, nat_id, public_ip in pending:
        _poll(lambda n=nat_id: _nat_state(ec2, n), lambda s: s == "available",
              timeout_s=600, interval_s=10,
              what=f"NAT gateway {label} ({nat_id}) becoming available")
        addresses = ec2.describe_nat_gateways(
            NatGatewayIds=[nat_id])["NatGateways"][0]["NatGatewayAddresses"]
        assert len(addresses) == 1 and addresses[0]["PublicIp"] == public_ip, (
            f"NAT gateway {label} ({nat_id!r}) reports addresses {addresses!r}; AllocateAddress "
            f"minted {public_ip!r} and a single-EIP public gateway must report exactly that one")
    assert st["eip_a"] != st["eip_b"], (
        f"both NAT gateways were given the same Elastic IP ({st['eip_a']!r})")

    # Gateway A is the route's target. Gateway B is available and UNREFERENCED.
    ec2.create_route(RouteTableId=st["private_rt"], DestinationCidrBlock="0.0.0.0/0",
                     NatGatewayId=st["nat_a"])


# ===== the arms =============================================================
def _arms(ctx, st) -> None:
    ec2 = ctx.client("ec2")
    _assert_default_route(ec2, st["private_rt"], st["nat_a"], "active", "a")

    # --- break EXACTLY ONE THING: delete gateway a. The route is not touched. ----------------
    ec2.delete_nat_gateway(NatGatewayId=st["nat_a"])
    _poll(lambda: _nat_state(ec2, st["nat_a"]), lambda s: s in ("deleted", "gone"),
          timeout_s=600, interval_s=10,
          what=f"NAT gateway a ({st['nat_a']}) reporting deleted")

    # The route still NAMES the deleted gateway and has silently become a blackhole. An emulator
    # that deletes the route row instead fails here, and nothing at the envelope level would see it.
    _poll(lambda: _default_route(ec2, st["private_rt"]),
          lambda r: r is not None and r.get("State") == "blackhole",
          timeout_s=_BLACKHOLE_WINDOW_S, interval_s=10,
          what=f"the 0.0.0.0/0 route in {st['private_rt']} turning blackhole")
    _assert_default_route(ec2, st["private_rt"], st["nat_a"], "blackhole", "a")
    state_b = _nat_state(ec2, st["nat_b"])
    assert state_b == "available", (
        f"NAT gateway b ({st['nat_b']!r}) is {state_b!r} after gateway a was deleted; deleting one "
        f"gateway must leave the other untouched")

    # --- the positive control: repoint at the unreferenced gateway b ------------------------
    ec2.replace_route(RouteTableId=st["private_rt"], DestinationCidrBlock="0.0.0.0/0",
                      NatGatewayId=st["nat_b"])
    _assert_default_route(ec2, st["private_rt"], st["nat_b"], "active", "b")


def _assert_default_route(ec2, rt_id, nat_id, state, label) -> None:
    """Independent read of the route table: which gateway the route NAMES, and what state it is in.
    Both matter -- a blackhole route still names its gateway, which is exactly the fact an emulator
    is most likely to model as a deleted row."""
    routes = _route_table(ec2, rt_id)["Routes"]
    defaults = [r for r in routes if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert len(defaults) == 1, (
        f"route table {rt_id!r} holds {len(defaults)} routes for 0.0.0.0/0, expected exactly one. "
        f"Routes: {routes!r}")
    assert defaults[0].get("NatGatewayId") == nat_id, (
        f"route table {rt_id!r} routes 0.0.0.0/0 to {defaults[0]!r}, expected NAT gateway {label} "
        f"({nat_id!r})")
    assert defaults[0]["State"] == state, (
        f"the 0.0.0.0/0 -> {nat_id!r} route is in state {defaults[0]['State']!r}, expected "
        f"{state!r}")
    assert [r for r in routes if str(r.get("GatewayId", "")).startswith("igw-")] == [], (
        f"the private route table must carry no internet-gateway route, or the route under test would "
        f"not be the table's only way out; it holds {routes!r}")


def _default_route(ec2, rt_id):
    for route in _route_table(ec2, rt_id)["Routes"]:
        if route.get("DestinationCidrBlock") == "0.0.0.0/0":
            return route
    return None


# ===== in-band teardown =====================================================
def _teardown(ctx, st) -> None:
    """Ordered in-band teardown with waits a registered cleanup cannot afford. Runs every step,
    then raises what it could not remove (with any failure in flight). Gateway a is already deleted by
    the arms; the delete is idempotent and a missing-gateway code is treated as gone."""
    ec2 = ctx.client("ec2")
    left: list = []
    steps: list = []

    def _step(label, fn):
        steps.append((label, fn))

    for nat_id in st.get("nats", []):
        _step(f"nat {nat_id}", lambda n=nat_id: ec2.delete_nat_gateway(NatGatewayId=n))
    for nat_id in st.get("nats", []):
        _step(f"nat-deleted {nat_id}", lambda n=nat_id: _poll(
            lambda: _nat_state(ec2, n), lambda s: s in ("deleted", "gone"),
            timeout_s=600, interval_s=10, what=f"NAT gateway {n} reporting deleted"))
    for alloc in st.get("eips", []):
        _step(f"eip {alloc}", lambda a=alloc: _retry_dependency(
            lambda: ec2.release_address(AllocationId=a),
            codes=("InvalidIPAddress.InUse",)))
    if st.get("vpc"):
        _step("eni-drain", lambda: _poll(
            lambda: _vpc_enis(ec2, st["vpc"]), lambda enis: enis == [],
            timeout_s=600, interval_s=10, what=f"every ENI in {st['vpc']!r} draining"))
    for rt_id, assoc in st.get("rt", []):
        _step(f"rt-assoc {assoc}", lambda a=assoc: ec2.disassociate_route_table(AssociationId=a))
    for rt_id in dict.fromkeys(r for r, _ in st.get("rt", [])):
        _step(f"rt {rt_id}", lambda r=rt_id: _retry_dependency(
            lambda: ec2.delete_route_table(RouteTableId=r)))
    for subnet in st.get("subnets", []):
        _step(f"subnet {subnet}", lambda s=subnet: _retry_dependency(
            lambda: ec2.delete_subnet(SubnetId=s)))
    if st.get("igw"):
        _step("igw", lambda: _detach_and_delete_igw(ec2, st["igw"], st["vpc"]))
    if st.get("vpc"):
        _step("vpc", lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=st["vpc"])))
    for label, fn in steps:
        try:
            fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code not in _GONE_CODES:
                left.append(f"{label}: {code}")
        except Exception as exc:  # noqa: BLE001 - collected, raised after the loop
            left.append(f"{label}: {exc!r}")
    if st.get("vpc"):
        try:
            still = ec2.describe_vpcs(VpcIds=[st["vpc"]])["Vpcs"]
            left.append(f"vpc {st['vpc']} is still describable: {still!r}")
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code != "InvalidVpcID.NotFound":
                raise
    if left:
        found = sys.exc_info()[1]
        raise AssertionError(
            (f"{found!r}; " if found else "")
            + f"teardown could not remove everything the check created: {left!r}"
        )


# ===== helpers ===============================================================
_GONE_CODES = ("NoSuchEntity", "InvalidVpcID.NotFound", "InvalidSubnetID.NotFound",
               "InvalidRouteTableID.NotFound", "InvalidGroup.NotFound",
               "InvalidInternetGatewayID.NotFound", "InvalidInstanceID.NotFound",
               "InvalidAssociationID.NotFound", "InvalidAllocationID.NotFound",
               "NatGatewayNotFound", "InvalidNatGatewayID.NotFound",
               "InvalidVpcEndpointId.NotFound")


def _backstop(ctx, fn):
    """Register *fn* as a backup of the in-band teardown: a `_GONE_CODES` not-found means the
    teardown already removed the resource; any other error raises."""
    def _run():
        try:
            fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _GONE_CODES:
                raise
    ctx.on_cleanup(_run)


def _tags_for(name):
    return [{"Key": "Name", "Value": name},
            {"Key": "sim2real", "Value": "nat-delete-blackholes-route"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _poll(probe, predicate, timeout_s, interval_s=5.0, what=""):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})")
        time.sleep(interval_s)


def _retry_dependency(fn, timeout_s=300, interval_s=10, codes=("DependencyViolation",)):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in codes and time.monotonic() < deadline:
                time.sleep(interval_s)
                continue
            raise


def _usable_zones(ec2, want):
    """`want` available availability zones (a NAT gateway per public subnet, one subnet per zone)."""
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(usable) >= want, f"this check needs {want} available AZs, the region offers {usable!r}"
    return usable[:want]


def _create_subnet(ctx, ec2, st, cidr, zone, tag_name):
    subnet_id = ec2.create_subnet(
        VpcId=st["vpc"], CidrBlock=cidr, AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags_for(tag_name)}],
    )["Subnet"]["SubnetId"]
    st["subnets"].append(subnet_id)
    _backstop(ctx, lambda: ec2.delete_subnet(SubnetId=subnet_id))
    return subnet_id

def _associate(ctx, ec2, st, rt_id, subnet_id):
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet_id)["AssociationId"]
    st["rt"].append((rt_id, assoc))
    _backstop(ctx, lambda: ec2.disassociate_route_table(AssociationId=assoc))
    return assoc

def _create_route_table(ctx, ec2, st, subnet_id, tag_name):
    rt_id = ec2.create_route_table(
        VpcId=st["vpc"],
        TagSpecifications=[{"ResourceType": "route-table", "Tags": _tags_for(tag_name)}],
    )["RouteTable"]["RouteTableId"]
    _backstop(ctx, lambda: ec2.delete_route_table(RouteTableId=rt_id))
    _associate(ctx, ec2, st, rt_id, subnet_id)
    return rt_id

def _nat_state(ec2, nat_id):
    try:
        nats = ec2.describe_nat_gateways(NatGatewayIds=[nat_id])["NatGateways"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in (
                "NatGatewayNotFound", "InvalidNatGatewayID.NotFound"):
            return "gone"
        raise
    return nats[0]["State"] if nats else "gone"

def _route_table(ec2, rt_id):
    return ec2.describe_route_tables(RouteTableIds=[rt_id])["RouteTables"][0]

def _vpc_enis(ec2, vpc_id):
    return [e["NetworkInterfaceId"] for e in ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]]

def _detach_and_delete_igw(ec2, igw_id, vpc_id):
    try:
        ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "Gateway.NotAttached":
            raise
    _retry_dependency(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
