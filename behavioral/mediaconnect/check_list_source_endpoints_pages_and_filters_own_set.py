"""list-source-endpoints-pages-and-filters-own-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-source-endpoints-pages-and-filters-own-set'
GROUP = 'source-endpoints'
SERVICES = ['mediaconnect']

_REGISTERED_ARN = re.compile(r"arn:aws[a-z-]*:mediaconnect:[a-z0-9-]+:\d{12}:sourceEndpoint:[a-z0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the endpoint's not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rist(name: str, port: int) -> dict:
    return {
        "Standard": {
            "Name": name,
            "SourceNetworkingConfiguration": {
                "Public": {"SourceAllowRules": [{"Cidr": "198.51.100.0/24"}]}
            },
            "ProtocolConfiguration": {
                "Rist": {"DestinationIngestPort": port, "RecoveryLatencyMilliseconds": 300}
            },
        }
    }


def _pages(mc, filters: list[dict], size: int) -> list[list[str]]:
    """ARNs per page of a filtered listing, ``size`` per request, until no token comes back."""
    pages, token = [], None
    while len(pages) < 20:
        kwargs = {"Filters": filters, "MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        page = mc.list_source_endpoints(**kwargs)
        pages.append([row["Arn"] for row in page["SourceEndpoints"]])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"listing still paging after 20 pages: {pages!r}")


def _until(read, done, ctx, what: str):
    """Re-read until ``done(value)``, bounded by the time the check has left."""
    budget = max(30.0, min(180.0, ctx.time_left() - 90.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _deregister_and_wait(mc, ctx, arn: str) -> None:
    mc.deregister_source_endpoint(Arn=arn)
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 20.0))
    while True:
        try:
            mc.get_source_endpoint(Arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"source endpoint {arn} still readable after deregistering")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A name-filtered ListSourceEndpoints pages one endpoint at a time through exactly the
    endpoints registered under that name, and a source-type filter narrows the same set.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/api/API_ListSourceEndpoints.html
    """
    mc = ctx.client("mediaconnect")
    stem = ctx.unique_name("sim2real-behav-srcpage-")
    arns, by_index = set(), []
    for i, port in enumerate((6000, 6002, 6004)):
        made = mc.register_source_endpoint(
            Configuration=_rist(f"{stem}-{i}", port), Tags={"sim2real": CHECK}
        )["SourceEndpoint"]
        arn = made["Arn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _deregister_and_wait(mc, ctx, a), "NotFoundException"))
        assert _REGISTERED_ARN.fullmatch(arn), f"endpoint {i} was registered with ARN {arn!r}"
        assert arn.endswith(":" + made["Id"]), f"endpoint {i} id {made['Id']!r} is not its ARN's tail"
        arns.add(arn)
        by_index.append(arn)

    by_name = [{"NameContains": [stem]}]
    pages = _until(
        lambda: _pages(mc, by_name, 1),
        lambda ps: {a for p in ps for a in p} == arns,
        ctx,
        "all three endpoints across pages",
    )
    flat = [a for p in pages for a in p]
    assert sorted(flat) == sorted(arns), (
        f"pages repeated or dropped endpoints: {pages!r}, expected each of {sorted(arns)!r} once"
    )
    assert all(len(p) <= 1 for p in pages), f"MaxResults=1 returned pages {pages!r}"

    standard = _pages(mc, by_name + [{"SourceTypes": ["STANDARD"]}], 100)
    assert sorted(a for p in standard for a in p) == sorted(arns), (
        f"a STANDARD type filter listed {standard!r}, expected all of {sorted(arns)!r}"
    )
    router = _pages(mc, by_name + [{"SourceTypes": ["ROUTER_OUTPUT"]}], 100)
    assert [a for p in router for a in p] == [], (
        f"a ROUTER_OUTPUT type filter listed standard endpoints: {router!r}"
    )
    one = _pages(mc, [{"NameContains": [f"{stem}-1"]}], 100)
    assert [a for p in one for a in p] == [by_index[1]], (
        f"a name filter on one endpoint's full name listed {one!r}, expected {by_index[1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
