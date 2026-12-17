"""route-server-amazon-side-asn-outside-range-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route-server-amazon-side-asn-outside-range-rejected"
GROUP = "route-server-asn"
SERVICES = ["ec2"]

_MAX_ASN = 4294967295
_RS_GONE = "InvalidRouteServerId.NotFound"
_RS_ID = re.compile(r"rs-[0-9a-f]+")
_TAG_KEY = "sim2real-asn-probe"


def _until(probe, done, *, budget_s: float, what: str):
    """Poll ``probe`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _route_server(ec2, rs_id):
    try:
        found = ec2.describe_route_servers(RouteServerIds=[rs_id])["RouteServers"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _RS_GONE:
            return None
        raise
    return found[0] if found else None


def _tagged(ec2, marker: str) -> list:
    """Every route server carrying this run's probe tag value, with its id and probe label."""
    found = []
    token = None
    while True:
        kw = {"Filters": [{"Name": f"tag:{_TAG_KEY}", "Values": [f"{marker}-*"]}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_route_servers(**kw)
        for rs in page["RouteServers"]:
            if rs["State"] in ("deleting", "deleted"):
                continue
            label = next(t["Value"] for t in rs.get("Tags", []) if t["Key"] == _TAG_KEY)
            found.append((label, rs["RouteServerId"]))
        token = page.get("NextToken")
        if not token:
            return found


def _create(ec2, asn: int, label: str):
    return ec2.create_route_server(
        AmazonSideAsn=asn,
        TagSpecifications=[{"ResourceType": "route-server",
                            "Tags": [{"Key": _TAG_KEY, "Value": label},
                                     {"Key": "sim2real", "Value": CHECK}]}],
    )["RouteServer"]["RouteServerId"]


def _delete_route_server(ctx, ec2, rs_id) -> None:
    """Delete the route server and wait until it is gone."""
    rs = _route_server(ec2, rs_id)
    # A deleted route server still lists and refuses a second delete with IncorrectState.
    if rs is not None and rs["State"] != "deleted":
        try:
            ec2.delete_route_server(RouteServerId=rs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _RS_GONE:
                raise
    _until(lambda: _route_server(ec2, rs_id), lambda r: r is None or r["State"] == "deleted",
           budget_s=_budget(ctx, 240.0), what=f"route server {rs_id} deleted")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRouteServer refuses an AmazonSideAsn one past 4294967295 and creates nothing,
    while the documented maximum 4294967295 is accepted and reads back unchanged.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-asn-")

    above = _MAX_ASN + 1
    try:
        rs_id = _create(ec2, above, f"{marker}-above")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda: _delete_route_server(ctx, ec2, rs_id))
        got = ("accepted", rs_id)
    want = ("InvalidParameterValue", f"Value (AmazonSideAsn) for {above} is invalid.")
    assert got == want, f"AmazonSideAsn={above} answered {got!r}, expected {want!r}"

    # The legal neighbour at the top of the range is accepted.
    control_id = _create(ec2, _MAX_ASN, f"{marker}-max")
    ctx.on_cleanup(lambda: _delete_route_server(ctx, ec2, control_id))
    assert isinstance(control_id, str) and _RS_ID.fullmatch(control_id), (
        f"control RouteServerId is not an rs- id: {control_id!r}"
    )
    control = _until(lambda: _route_server(ec2, control_id),
                     lambda r: r is not None and r["State"] == "available",
                     budget_s=_budget(ctx, 300.0), what="control route server available")
    assert control["AmazonSideAsn"] == _MAX_ASN, f"control read back {control!r}"

    # Only the control carries this run's probe tag: the refused request left no route server.
    seen = _until(lambda: _tagged(ec2, marker), lambda s: bool(s),
                  budget_s=_budget(ctx, 60.0), what="tag-filtered listing shows the control")
    assert seen == [(f"{marker}-max", control_id)], (
        f"route servers carrying the probe tag: {seen!r}, expected only the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
