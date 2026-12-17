"""route-server-propagation-into-an-unassociated-vpc-table-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route-server-propagation-into-an-unassociated-vpc-table-rejected"
GROUP = "route-server"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern: str, what: str) -> None:
    """Raise unless ``value`` matches the documented id ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} has an unexpected form: {value!r}"
    )


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait_for(read, done, *, budget_s: float, what: str):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _server_state(ec2, rs_id: str):
    try:
        found = ec2.describe_route_servers(RouteServerIds=[rs_id])["RouteServers"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteServerId.NotFound":
            return "gone"
        raise
    return found[0]["State"] if found else "gone"


def _propagations(ec2, rs_id: str, rt_id: str | None = None) -> dict:
    """``{route table id: state}`` of the route server's propagations, optionally for one table."""
    kwargs = {"RouteServerId": rs_id}
    if rt_id is not None:
        kwargs["RouteTableId"] = rt_id
    found = ec2.get_route_server_propagations(**kwargs)["RouteServerPropagations"]
    return {p["RouteTableId"]: p["State"] for p in found}


def _remaining(ec2, rs_id: str, rt_id: str | None = None) -> dict:
    """Propagations as ``_propagations`` reads them; NotPropagated is read as none."""
    try:
        return _propagations(ec2, rs_id, rt_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteServerId.NotPropagated":
            return {}
        raise


def _associations(ec2, rs_id: str) -> dict:
    """``{vpc id: state}``; a route server with no VPC left answers NotAssociated, read as none."""
    try:
        found = ec2.get_route_server_associations(RouteServerId=rs_id)["RouteServerAssociations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRouteServerId.NotAssociated":
            return {}
        raise
    return {a["VpcId"]: a["State"] for a in found}


def _delete_server(ec2, rs_id: str) -> None:
    """Delete the route server unless a read shows it gone, then wait until it is."""
    if _server_state(ec2, rs_id) in ("deleted", "gone"):
        return
    ec2.delete_route_server(RouteServerId=rs_id)
    _wait_for(lambda: _server_state(ec2, rs_id), lambda s: s in ("deleted", "gone"),
              budget_s=600, what="route server deleted")


def _disassociate(ec2, rs_id: str, vpc_id: str) -> None:
    """Disassociate the VPC unless no association is left, then wait until none is."""
    if vpc_id not in _associations(ec2, rs_id):
        return
    ec2.disassociate_route_server(RouteServerId=rs_id, VpcId=vpc_id)
    _wait_for(lambda: _associations(ec2, rs_id), lambda a: vpc_id not in a,
              budget_s=600, what="route server disassociated")


def _stop_propagation(ec2, rs_id: str, rt_id: str) -> None:
    """Disable propagation into ``rt_id`` unless none is left, then wait until none is."""
    if rt_id not in _remaining(ec2, rs_id):
        return
    ec2.disable_route_server_propagation(RouteServerId=rs_id, RouteTableId=rt_id)
    _wait_for(lambda: _remaining(ec2, rs_id), lambda p: rt_id not in p,
              budget_s=600, what="propagation removed")


def _vpc(ctx, ec2, cidr: str, tag: list) -> tuple[str, str]:
    """A new VPC and a new route table of its own."""
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "CreateVpc's VpcId")
    rt_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tag}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                             "InvalidRouteTableID.NotFound"))
    _shaped(rt_id, r"rtb-[0-9a-f]{8,17}", "CreateRouteTable's RouteTableId")
    return vpc_id, rt_id


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """EnableRouteServerPropagation refuses a table of a VPC the route server is not associated with,
    while a table of its associated VPC settles available in GetRouteServerPropagations.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/route-server-tutorial-enable-prop.html
    """
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc_id, rt_id = _vpc(ctx, ec2, "10.91.0.0/16", tag)
    other_vpc, other_rt = _vpc(ctx, ec2, "10.92.0.0/16", tag)
    assert other_vpc != vpc_id and other_rt != rt_id, (
        "the second CreateVpc or CreateRouteTable answered the first one's id"
    )

    rs_id = ec2.create_route_server(
        AmazonSideAsn=65011,
        TagSpecifications=[{"ResourceType": "route-server", "Tags": tag}],
    )["RouteServer"]["RouteServerId"]
    ctx.on_cleanup(lambda: _delete_server(ec2, rs_id))
    _shaped(rs_id, r"rs-[0-9a-f]{8,17}", "CreateRouteServer's RouteServerId")
    state = _wait_for(lambda: _server_state(ec2, rs_id), lambda s: s in ("available", "gone"),
                      budget_s=600, what="route server available")
    assert state == "available", f"the route server settled {state!r}"

    ec2.associate_route_server(RouteServerId=rs_id, VpcId=vpc_id)
    ctx.on_cleanup(lambda: _disassociate(ec2, rs_id, vpc_id))
    assoc = _wait_for(lambda: _associations(ec2, rs_id), lambda a: a.get(vpc_id) == "associated",
                      budget_s=600, what="route server associated")
    assert assoc == {vpc_id: "associated"}, f"the route server's associations read {assoc!r}"

    got = _refusal(lambda: ec2.enable_route_server_propagation(
        RouteServerId=rs_id, RouteTableId=other_rt))
    want = (
        "InvalidParameterValue",
        f"Route Table {other_rt} does not exist in the Route Server's associated VPC",
    )
    assert got == want, f"propagating into the other VPC's table answered {got!r}, want {want!r}"
    not_propagated = (
        "InvalidRouteServerId.NotPropagated",
        f"Route Server {rs_id} is not propagated to Route Table {other_rt}.",
    )
    read = _refusal(lambda: _propagations(ec2, rs_id, other_rt))
    assert read == not_propagated, f"reading the refused table's propagation answered {read!r}"

    started = ec2.enable_route_server_propagation(
        RouteServerId=rs_id, RouteTableId=rt_id)["RouteServerPropagation"]
    ctx.on_cleanup(lambda: _stop_propagation(ec2, rs_id, rt_id))
    assert (started["RouteServerId"], started["RouteTableId"]) == (rs_id, rt_id), (
        "EnableRouteServerPropagation answered for a different route server or table"
    )
    assert started["State"] in ("pending", "available"), (
        f"EnableRouteServerPropagation answered state {started['State']!r}"
    )
    settled = _wait_for(lambda: _remaining(ec2, rs_id, rt_id),
                        lambda p: p.get(rt_id) == "available",
                        budget_s=600, what="propagation available")
    assert settled == {rt_id: "available"}, f"the propagation reads {settled!r}"
    everything = _propagations(ec2, rs_id)
    assert everything == {rt_id: "available"}, (
        f"the route server lists propagations {everything!r}, expected only the associated table's"
    )
    read = _refusal(lambda: _propagations(ec2, rs_id, other_rt))
    assert read == not_propagated, (
        f"after the accepted propagation, reading the refused table answered {read!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
