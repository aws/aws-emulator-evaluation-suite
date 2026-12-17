"""transit-gateway-multicast-domains-small-pages-concatenate-to-the-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-multicast-domains-small-pages-concatenate-to-the-full-list"
GROUP = "pagination"
SERVICES = ["ec2"]

_DOMAINS = 7
_PAGE = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float, reserve: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(10.0, min(cap, left - reserve))


def _until(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _tags(name: str, kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK},
    ]}]


def _gateway_state(ec2, tgw_id: str) -> str:
    gws = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return gws[0]["State"] if gws else "absent"


def _delete_gateway(ctx, ec2, tgw_id: str) -> None:
    """Wait until no domain on the gateway is live, then delete it and wait until it reads deleted."""
    if _gateway_state(ec2, tgw_id) == "deleted":
        return
    _until(lambda: _domain_states(ec2, tgw_id),
           lambda s: all(v == "deleted" for v in s.values()),
           _budget(ctx, 600, 30), "every multicast domain on the gateway deleting")
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _until(lambda: _gateway_state(ec2, tgw_id), lambda s: s in ("deleted", "absent"),
           _budget(ctx, 900, 30), "the transit gateway deleting")


def _domain_states(ec2, tgw_id: str) -> dict:
    """``{domain id: state}`` for every multicast domain on the gateway, unpaged by the caller."""
    states = {}
    token = None
    while True:
        kwargs = {"Filters": [{"Name": "transit-gateway-id", "Values": [tgw_id]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_transit_gateway_multicast_domains(**kwargs)
        for d in page["TransitGatewayMulticastDomains"]:
            states[d["TransitGatewayMulticastDomainId"]] = d["State"]
        token = page.get("NextToken")
        if not token:
            return states


def _delete_domain(ctx, ec2, tgw_id: str, domain_id: str) -> None:
    """Issue the domain's delete once it has left pending; the gateway's teardown waits for it."""
    state = _until(lambda: _domain_states(ec2, tgw_id).get(domain_id, "deleted"),
                   lambda s: s != "pending", _budget(ctx, 300, 30), "the domain leaving pending")
    if state not in ("deleting", "deleted"):
        ec2.delete_transit_gateway_multicast_domain(TransitGatewayMulticastDomainId=domain_id)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTransitGatewayMulticastDomains paged at MaxResults 5 returns pages of at most 5
    whose concatenation is the unpaged list of the gateway's domains, with no domain twice.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/manage-domain.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tgwmc-")
    tgw_id = ec2.create_transit_gateway(
        Description=name,
        Options={"MulticastSupport": "enable"},
        TagSpecifications=_tags(name, "transit-gateway"),
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _delete_gateway(ctx, ec2, tgw_id),
                             "InvalidTransitGatewayID.NotFound"))
    assert tgw_id.startswith("tgw-"), "the create returned a gateway id without the tgw- prefix"
    _until(lambda: _gateway_state(ec2, tgw_id), lambda s: s == "available",
           _budget(ctx, 600, 900), "the transit gateway becoming available")

    created = []
    for _ in range(_DOMAINS):
        domain_id = ec2.create_transit_gateway_multicast_domain(
            TransitGatewayId=tgw_id,
            TagSpecifications=_tags(name, "transit-gateway-multicast-domain"),
        )["TransitGatewayMulticastDomain"]["TransitGatewayMulticastDomainId"]
        ctx.on_cleanup(_teardown(lambda d=domain_id: _delete_domain(ctx, ec2, tgw_id, d),
                                 "InvalidTransitGatewayMulticastDomainId.NotFound"))
        assert domain_id.startswith("tgw-mcast-domain-"), (
            "the create returned a domain id without the tgw-mcast-domain- prefix"
        )
        created.append(domain_id)

    full = _until(lambda: _domain_states(ec2, tgw_id),
                  lambda s: set(created) <= set(s) and all(s[d] == "available" for d in created),
                  _budget(ctx, 600, 900), "every created domain becoming available")
    assert set(full) == set(created), (
        f"the unpaged list holds {len(full)} domains; expected exactly the {_DOMAINS} created"
    )

    pages = []
    token = None
    for _ in range(_DOMAINS + 2):
        kwargs = {"Filters": [{"Name": "transit-gateway-id", "Values": [tgw_id]}],
                  "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_transit_gateway_multicast_domains(**kwargs)
        pages.append([d["TransitGatewayMulticastDomainId"]
                      for d in page["TransitGatewayMulticastDomains"]])
        token = page.get("NextToken")
        if not token:
            break
    assert not token, f"paging did not end within {_DOMAINS + 2} pages"

    sizes = [len(p) for p in pages]
    assert all(n <= _PAGE for n in sizes), f"page sizes {sizes!r} exceed MaxResults {_PAGE}"
    assert len(pages) >= 2, f"{_DOMAINS} domains at MaxResults {_PAGE} came back in one page"
    assert sizes[:2] == [_PAGE, _DOMAINS - _PAGE], (
        f"page sizes {sizes!r}; expected a full first page of {_PAGE} "
        f"then the remaining {_DOMAINS - _PAGE}"
    )
    joined = [d for p in pages for d in p]
    assert len(joined) == len(set(joined)), (
        f"a domain appeared on more than one page: {len(joined)} ids, {len(set(joined))} distinct"
    )
    assert set(joined) == set(full), (
        f"the pages hold {len(set(joined))} domains, the unpaged list {len(full)}; "
        f"missing {len(set(full) - set(joined))}, extra {len(set(joined) - set(full))}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
