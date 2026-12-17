"""create-route-server-repeated-client-token-returns-the-same-route-server."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-route-server-repeated-client-token-returns-the-same-route-server"
GROUP = "idempotency"
SERVICES = ["ec2"]

_ASN = 65031


def _servers(ec2, marker):
    """Route servers (not deleted) carrying this run's marker tag."""
    found = []
    for page in ec2.get_paginator("describe_route_servers").paginate(
        Filters=[{"Name": "tag:sim2real-run", "Values": [marker]}]
    ):
        found.extend(s for s in page["RouteServers"] if s["State"] != "deleted")
    return found


def _delete_server(ec2, server_id):
    """Delete a route server and wait until it reads deleted or not found."""
    try:
        ec2.delete_route_server(RouteServerId=server_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRouteServerId.NotFound":
            raise
        return
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            got = ec2.describe_route_servers(RouteServerIds=[server_id])["RouteServers"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRouteServerId.NotFound":
                return
            raise
        if not got or got[0]["State"] == "deleted":
            return
        time.sleep(2)
    raise AssertionError("route server did not finish deleting within 300 s")


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateRouteServer repeated with one ClientToken and identical parameters returns the same
    route server and makes no second one; the token reused with another ASN is InvalidClientToken.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-rs-")
    token = str(uuid.uuid4())
    spec = [{"ResourceType": "route-server",
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-run", "Value": marker}]}]

    first = ec2.create_route_server(AmazonSideAsn=_ASN, ClientToken=token, TagSpecifications=spec)
    server_id = first["RouteServer"]["RouteServerId"]
    ctx.on_cleanup(lambda sid=server_id: _delete_server(ec2, sid))
    assert re.fullmatch(r"rs-[0-9a-f]{8,17}", server_id), f"unexpected route server id shape {server_id!r}"

    second = ec2.create_route_server(AmazonSideAsn=_ASN, ClientToken=token, TagSpecifications=spec)
    repeat_id = second["RouteServer"]["RouteServerId"]
    if repeat_id != server_id:
        ctx.on_cleanup(lambda sid=repeat_id: _delete_server(ec2, sid))
    assert repeat_id == server_id, "the repeated create with the same ClientToken returned another route server"
    assert second["RouteServer"]["AmazonSideAsn"] == _ASN, (
        f"the repeated create answered AmazonSideAsn {second['RouteServer']['AmazonSideAsn']!r}"
    )

    deadline = time.monotonic() + 300
    while True:
        mine = _servers(ec2, marker)
        if [s["RouteServerId"] for s in mine] == [server_id] and mine[0]["State"] == "available":
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"expected one available route server for this run, read {[s['State'] for s in mine]!r}"
            )
        time.sleep(2)
    assert mine[0]["AmazonSideAsn"] == _ASN, f"read back AmazonSideAsn {mine[0]['AmazonSideAsn']!r}"

    def reuse_token():
        got = ec2.create_route_server(AmazonSideAsn=_ASN + 1, ClientToken=token, TagSpecifications=spec)
        extra = got["RouteServer"]["RouteServerId"]
        if extra != server_id:
            ctx.on_cleanup(lambda sid=extra: _delete_server(ec2, sid))
        return got

    code, message = _refusal(reuse_token)
    assert (code, message) == ("InvalidClientToken", f"Client token {token} is invalid."), (
        f"the token reused with another ASN gave {code!r}: {message!r}"
    )
    after = [s["RouteServerId"] for s in _servers(ec2, marker)]
    assert after == [server_id], f"after the refused create this run holds {len(after)} route servers"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
