"""list-destination-endpoints-name-filter-and-paging."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-destination-endpoints-name-filter-and-paging"
GROUP = "endpoints"
SERVICES = ["mediaconnect"]


def _wait_s(ctx, cap: float) -> float:
    """A wait bounded by what the runner leaves this check, with a floor."""
    left = ctx.time_left()
    return max(20.0, min(cap, (left if left is not None else cap) - 30.0))


def _names(mc, needle: str, page_size: int | None = None) -> tuple[set, int]:
    """Names listed under a NameContains filter, followed page by page; and the largest page."""
    names: set = set()
    largest = 0
    kwargs: dict = {"Filters": [{"NameContains": [needle]}]}
    if page_size:
        kwargs["MaxResults"] = page_size
    for _ in range(20):
        page = mc.list_destination_endpoints(**kwargs)
        items = page["DestinationEndpoints"]
        largest = max(largest, len(items))
        names.update(item["Name"] for item in items)
        token = page.get("NextToken")
        if not token:
            return names, largest
        kwargs["NextToken"] = token
    raise AssertionError(f"listing under {needle!r} did not end within 20 pages")


def _until(observe, done, budget_s: float, what: str):
    """Re-read ``observe()`` until ``done(result)``; fail quoting the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        result = observe()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {result!r}")
        time.sleep(2)


def _deregister(mc, arn: str, budget_s: float) -> None:
    """Deregister ``arn`` and wait until a read no longer finds it; not found means already gone."""
    try:
        mc.deregister_destination_endpoint(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            mc.get_destination_endpoint(Arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{arn} still readable {budget_s:.0f}s after deregistering")
        time.sleep(2)


def _register(mc, name: str, port: int) -> str:
    return mc.register_destination_endpoint(
        Configuration={
            "Standard": {
                "Name": name,
                "ProtocolConfiguration": {
                    "Rtp": {
                        "DestinationAddress": "203.0.113.30",
                        "DestinationIngestPort": port,
                        "ForwardErrorCorrectionState": "ENABLED",
                    }
                },
                "DestinationNetworkingConfiguration": {
                    "Public": {"DestinationAllowRules": [{"Cidr": "203.0.113.0/24"}]}
                },
            }
        },
        Tags={"sim2real": CHECK},
    )["DestinationEndpoint"]["Arn"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """NameContains matches a substring anywhere in an endpoint's name, a one-item page size still
    yields every match across pages, and a deregistered endpoint leaves the filtered listing.
    """
    mc = ctx.client("mediaconnect")
    base = ctx.unique_name("sim2real-behav-mclst-")
    first, second = f"{base}-red", f"{base}-blue"

    first_arn = _register(mc, first, 7000)
    ctx.on_cleanup(lambda a=first_arn: _deregister(mc, a, 120.0))
    second_arn = _register(mc, second, 7002)
    ctx.on_cleanup(lambda a=second_arn: _deregister(mc, a, 120.0))

    both = {first, second}
    listed, _ = _until(lambda: _names(mc, base), lambda r: r[0] == both,
                       _wait_s(ctx, 120.0), "both endpoints listed under the shared name part")
    assert listed == both, f"filter {base!r} listed {sorted(listed)!r}, expected {sorted(both)!r}"

    paged, largest = _names(mc, base, page_size=1)
    assert paged == both, f"one-item pages listed {sorted(paged)!r}, expected {sorted(both)!r}"
    assert largest <= 1, f"a page asked for MaxResults=1 held {largest} endpoints"

    # The name's random tail plus a colour is a substring that is neither a prefix nor a suffix.
    middle = f"{base[-6:]}-bl"
    narrow, _ = _names(mc, middle)
    assert narrow == {second}, f"filter {middle!r} listed {sorted(narrow)!r}, expected only {second!r}"

    mc.deregister_destination_endpoint(Arn=first_arn)
    remaining, _ = _until(lambda: _names(mc, base), lambda r: first not in r[0],
                          _wait_s(ctx, 120.0), "the deregistered endpoint leaving the listing")
    assert remaining == {second}, (
        f"after deregistering {first!r} the filter listed {sorted(remaining)!r}, expected {[second]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
