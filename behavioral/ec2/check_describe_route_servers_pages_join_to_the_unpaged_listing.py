"""describe-route-servers-pages-join-to-the-unpaged-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-route-servers-pages-join-to-the-unpaged-listing"
GROUP = "pagination"
SERVICES = ["ec2"]

_PAGE = 5
_SERVERS = _PAGE + 1
_ASN_BASE = 65101


def _drop_route_server(ec2, server_id: str) -> None:
    try:
        ec2.delete_route_server(RouteServerId=server_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRouteServerId.NotFound":
            raise


def _wait_gone(ec2, server_ids: list[str]) -> None:
    """Wait until every route server in ``server_ids`` is absent or reads as deleted."""
    deadline = time.monotonic() + 300
    while server_ids:
        live = []
        for sid in server_ids:
            try:
                found = ec2.describe_route_servers(RouteServerIds=[sid])["RouteServers"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidRouteServerId.NotFound":
                    continue
                raise
            if any(r.get("State") != "deleted" for r in found):
                live.append(sid)
        if not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(live)} route server(s) still not deleted")
        time.sleep(2)


def _wait_available(ec2, server_ids: list[str], budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        servers = ec2.describe_route_servers(RouteServerIds=server_ids)["RouteServers"]
        states = {r["RouteServerId"]: r.get("State") for r in servers}
        if len(states) == len(server_ids) and set(states.values()) == {"available"}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"route servers did not all reach available: {sorted(states.values())!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeRouteServers paged at its minimum page size returns pages that join to the unpaged
    listing: every route server the caller owns appears exactly once and no page exceeds MaxResults.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-rs-page-")

    owned: list[str] = []
    ctx.on_cleanup(lambda: _wait_gone(ec2, list(owned)))
    for i in range(_SERVERS):
        made = ec2.create_route_server(
            AmazonSideAsn=_ASN_BASE + i,
            TagSpecifications=[{
                "ResourceType": "route-server",
                "Tags": [{"Key": "sim2real", "Value": marker},
                         {"Key": "Name", "Value": f"{marker}-{i}"}],
            }],
        )["RouteServer"]
        server_id = made["RouteServerId"]
        ctx.on_cleanup(lambda sid=server_id: _drop_route_server(ec2, sid))
        assert re.fullmatch(r"rs-[0-9a-f]{8,17}", server_id), f"route server id shape: {server_id!r}"
        assert made["AmazonSideAsn"] == _ASN_BASE + i, (
            f"route server {i} came back with ASN {made['AmazonSideAsn']!r}, sent {_ASN_BASE + i}"
        )
        owned.append(server_id)

    left = ctx.time_left()
    left = 900.0 if left is None else left
    _wait_available(ec2, owned, max(30.0, min(600.0, left - 300)))

    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = {"MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        resp = ec2.describe_route_servers(**kwargs)
        page = [r["RouteServerId"] for r in resp["RouteServers"]]
        assert len(page) <= _PAGE, f"a page held {len(page)} route servers with MaxResults {_PAGE}"
        pages.append(page)
        token = resp.get("NextToken")
        if not token:
            break
        assert len(pages) < 50, f"paging did not end after {len(pages)} pages"

    joined = [sid for page in pages for sid in page]
    repeated = sorted({sid for sid in joined if joined.count(sid) > 1})
    assert repeated == [], f"{len(repeated)} route server(s) appeared on more than one page"
    missing = [sid for sid in owned if sid not in joined]
    assert missing == [], (
        f"{len(missing)} of {len(owned)} owned route servers are missing from the joined pages"
    )
    assert len(pages) >= 2, (
        f"{len(owned)} route servers at MaxResults {_PAGE} came back on {len(pages)} page(s)"
    )

    unpaged = [r["RouteServerId"] for r in ec2.describe_route_servers()["RouteServers"]]
    owned_unpaged = sorted(sid for sid in unpaged if sid in owned)
    owned_joined = sorted(sid for sid in joined if sid in owned)
    assert owned_joined == owned_unpaged == sorted(owned), (
        f"owned route servers: {len(owned_joined)} across pages, {len(owned_unpaged)} unpaged, "
        f"{len(owned)} created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
