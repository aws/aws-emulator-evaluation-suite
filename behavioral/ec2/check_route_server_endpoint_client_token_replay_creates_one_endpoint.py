"""route-server-endpoint-client-token-replay-creates-one-endpoint."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route-server-endpoint-client-token-replay-creates-one-endpoint"
GROUP = "route-server-idempotency"
SERVICES = ["ec2"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s):
    """Re-read until ``done(value)``; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _tagspec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _server_state(ec2, rs_id):
    servers = ec2.describe_route_servers(RouteServerIds=[rs_id])["RouteServers"]
    return servers[0]["State"] if servers else "deleted"


def _associations(ec2, rs_id):
    try:
        return ec2.get_route_server_associations(RouteServerId=rs_id)["RouteServerAssociations"]
    except ClientError as exc:
        # A route server with no association answers this code rather than an empty list.
        if exc.response["Error"]["Code"] == "InvalidRouteServerId.NotAssociated":
            return []
        raise


def _endpoints_of(ec2, rs_id):
    found = []
    for page in ec2.get_paginator("describe_route_server_endpoints").paginate():
        found.extend(e for e in page["RouteServerEndpoints"]
                     if e["RouteServerId"] == rs_id and e["State"] != "deleted")
    return found


def _endpoint_state(ec2, ep_id):
    eps = ec2.describe_route_server_endpoints(RouteServerEndpointIds=[ep_id])["RouteServerEndpoints"]
    return eps[0]["State"] if eps else "deleted"


def _delete_endpoint(ec2, ep_id):
    # A pending endpoint refuses deletion, so wait for it to settle first.
    state = _until(lambda: _endpoint_state(ec2, ep_id),
                   lambda s: s in ("available", "failed", "deleted"), "endpoint settled", 600)
    if state == "deleted":
        return
    ec2.delete_route_server_endpoint(RouteServerEndpointId=ep_id)
    _until(lambda: _endpoint_state(ec2, ep_id), lambda s: s == "deleted", "endpoint deleted", 600)


def _disassociate(ec2, rs_id, vpc_id):
    ec2.disassociate_route_server(RouteServerId=rs_id, VpcId=vpc_id)
    _until(lambda: [a for a in _associations(ec2, rs_id) if a["VpcId"] == vpc_id],
           lambda left: not left, "association removed", 300)


def _delete_server(ec2, rs_id):
    ec2.delete_route_server(RouteServerId=rs_id)
    _until(lambda: _server_state(ec2, rs_id), lambda s: s == "deleted", "route server deleted", 300)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateRouteServerEndpoint replayed with its client token and identical parameters returns the
    first endpoint, and the route server and subnet end with one endpoint and one interface.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rse-idem-")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region lists no available zone"

    vpc_id = ec2.create_vpc(CidrBlock="10.94.0.0/24",
                            TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), (
        f"CreateVpc returned an id of length {len(vpc_id)} that is not vpc- shaped"
    )
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.94.0.0/26", AvailabilityZone=zones[0],
                                  TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned an id of length {len(subnet_id)} that is not subnet- shaped"
    )

    rs_id = ec2.create_route_server(
        AmazonSideAsn=65010, TagSpecifications=_tagspec("route-server", name)
    )["RouteServer"]["RouteServerId"]
    ctx.on_cleanup(_teardown(lambda: _delete_server(ec2, rs_id), "InvalidRouteServerId.NotFound"))
    assert re.fullmatch(r"rs-[0-9a-f]{8,17}", rs_id), (
        f"CreateRouteServer returned an id of length {len(rs_id)} that is not rs- shaped"
    )
    _until(lambda: _server_state(ec2, rs_id), lambda s: s == "available", "route server available", 600)

    ec2.associate_route_server(RouteServerId=rs_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(lambda: _disassociate(ec2, rs_id, vpc_id),
                             "InvalidRouteServerId.NotAssociated"))
    _until(lambda: [a["State"] for a in _associations(ec2, rs_id) if a["VpcId"] == vpc_id],
           lambda s: s == ["associated"], "association associated", 600)

    token = ctx.unique_name("tok-")
    request = {"RouteServerId": rs_id, "SubnetId": subnet_id, "ClientToken": token,
               "TagSpecifications": _tagspec("route-server-endpoint", name)}
    first = ec2.create_route_server_endpoint(**request)["RouteServerEndpoint"]
    ep_id = first["RouteServerEndpointId"]
    ctx.on_cleanup(_teardown(lambda: _delete_endpoint(ec2, ep_id),
                             "InvalidRouteServerEndpointId.NotFound"))
    assert re.fullmatch(r"rse-[0-9a-f]{8,17}", ep_id), (
        f"CreateRouteServerEndpoint returned an id of length {len(ep_id)} that is not rse- shaped"
    )

    second = ec2.create_route_server_endpoint(**request)["RouteServerEndpoint"]
    assert second["RouteServerEndpointId"] == ep_id, (
        "the replay returned an endpoint id that differs from the first call's"
    )
    assert (second["RouteServerId"], second["SubnetId"]) == (rs_id, subnet_id), (
        "the replay returned an endpoint on another route server or subnet"
    )

    ready = _until(lambda: _endpoints_of(ec2, rs_id),
                   lambda eps: bool(eps) and all(e["State"] == "available" for e in eps),
                   "every endpoint available", 900)
    assert [e["RouteServerEndpointId"] for e in ready] == [ep_id], (
        f"the route server lists {len(ready)} endpoint(s) after the replay, expected the first one only"
    )
    eni_id = ready[0].get("EniId")
    assert isinstance(eni_id, str) and re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), (
        f"the available endpoint's EniId is not eni- shaped; members {sorted(ready[0])!r}"
    )

    third = ec2.create_route_server_endpoint(**request)["RouteServerEndpoint"]
    assert third["RouteServerEndpointId"] == ep_id, (
        "a replay after the endpoint became available returned another endpoint id"
    )
    enis = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    ):
        enis.extend(page["NetworkInterfaces"])
    assert [n["NetworkInterfaceId"] for n in enis] == [eni_id], (
        f"the subnet holds {len(enis)} interface(s), expected only the endpoint's one"
    )
    after = _endpoints_of(ec2, rs_id)
    assert [e["RouteServerEndpointId"] for e in after] == [ep_id], (
        f"the route server lists {len(after)} endpoint(s) after the last replay"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
