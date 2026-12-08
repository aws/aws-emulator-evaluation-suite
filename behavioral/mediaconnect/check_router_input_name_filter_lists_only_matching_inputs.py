"""router-input-name-filter-lists-only-matching-inputs."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "router-input-name-filter-lists-only-matching-inputs"
GROUP = "listing"
SERVICES = ["mediaconnect"]

_TAGS = {"sim2real": CHECK}


def _wait(ctx, what: str, read, done, budget_s: float = 180.0):
    """Poll ``read()`` until ``done(value)``, within the check's remaining time."""
    deadline = time.monotonic() + min(budget_s, max(30.0, ctx.time_left() - 60.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


def _gone(fn) -> bool:
    """True once ``fn`` answers NotFoundException; any other error raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _names(mc, *needles: str) -> list:
    """Names ListRouterInputs returns under one nameContains filter, every page followed."""
    names, token = [], None
    for _ in range(20):
        kwargs = {"MaxResults": 10, "Filters": [{"NameContains": list(needles)}]}
        if token:
            kwargs["NextToken"] = token
        page = mc.list_router_inputs(**kwargs)
        names.extend(i["Name"] for i in page["RouterInputs"])
        token = page.get("NextToken")
        if not token:
            return sorted(names)
    raise AssertionError(f"ListRouterInputs filtered by {needles!r} did not end within 20 pages")


def _delete_input(ctx, mc, arn: str) -> None:
    """Delete one standby router input and wait until it reads not found."""
    if not _gone(lambda: mc.delete_router_input(Arn=arn)):
        _wait(ctx, f"router input {arn} still readable after delete", lambda: _gone(
            lambda: mc.get_router_input(Arn=arn)), bool)


def _delete_interface(ctx, mc, arn: str) -> None:
    """Delete the network interface once nothing uses it, and wait until it reads not found."""
    if not _gone(lambda: mc.delete_router_network_interface(Arn=arn)):
        _wait(ctx, f"network interface {arn} still readable after delete", lambda: _gone(
            lambda: mc.get_router_network_interface(Arn=arn)), bool)


def _create_input(ctx, mc, name: str, nic_arn: str, port: int) -> str:
    resp = mc.create_router_input(
        Name=name,
        Configuration={"Standard": {
            "NetworkInterfaceArn": nic_arn,
            "Protocol": "RTP",
            "ProtocolConfiguration": {"Rtp": {"Port": port}},
        }},
        MaximumBitrate=4_000_000,
        RoutingScope="REGIONAL",
        Tier="INPUT_20",
        Tags=_TAGS,
    )
    return resp["RouterInput"]["Arn"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A nameContains filter lists every router input whose name holds the text and no other;
    a deleted input leaves the filtered listing while its sibling stays.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/api/API_ListRouterInputs.html
    """
    mc = ctx.client("mediaconnect")
    prefix = "sim2real-behav-rin-"
    stem = ctx.unique_name(prefix)
    token = stem[len(prefix):]
    alpha, beta = f"{stem}-alpha", f"{stem}-beta"

    nic = mc.create_router_network_interface(
        Name=ctx.unique_name("sim2real-behav-rni-"),
        Configuration={"Public": {"AllowRules": [{"Cidr": "203.0.113.0/24"}]}},
        Tags=_TAGS,
    )["RouterNetworkInterface"]["Arn"]
    ctx.on_cleanup(lambda arn=nic: _delete_interface(ctx, mc, arn))
    state = _wait(ctx, "network interface never ACTIVE", lambda: mc.get_router_network_interface(
        Arn=nic)["RouterNetworkInterface"]["State"], lambda s: s in ("ACTIVE", "ERROR"))
    assert state == "ACTIVE", f"network interface settled in {state!r}, expected ACTIVE"

    alpha_arn = _create_input(ctx, mc, alpha, nic, 5010)
    ctx.on_cleanup(lambda arn=alpha_arn: _delete_input(ctx, mc, arn))
    beta_arn = _create_input(ctx, mc, beta, nic, 5020)
    ctx.on_cleanup(lambda arn=beta_arn: _delete_input(ctx, mc, arn))
    for arn in (alpha_arn, beta_arn):
        state = _wait(ctx, f"router input {arn} never STANDBY", lambda a=arn: mc.get_router_input(
            Arn=a)["RouterInput"]["State"], lambda s: s in ("STANDBY", "ERROR"))
        assert state == "STANDBY", f"router input settled in {state!r}, expected STANDBY"

    both = _wait(ctx, "both inputs never listed under the shared stem",
                 lambda: _names(mc, stem), lambda n: n == sorted([alpha, beta]))
    assert both == sorted([alpha, beta]), f"stem filter listed {both!r}"
    only_alpha = _names(mc, f"{stem}-alph")
    assert only_alpha == [alpha], f"filter on alpha's suffix listed {only_alpha!r}, expected only {alpha!r}"
    interior = _names(mc, f"{token}-alph")
    assert interior == [alpha], f"filter on a fragment inside alpha's name listed {interior!r}, expected only {alpha!r}"
    trailing = _names(mc, f"{token}-beta")
    assert trailing == [beta], f"filter on the end of beta's name listed {trailing!r}, expected only {beta!r}"
    neither = _names(mc, f"{stem}-gamma")
    assert neither == [], f"filter matching no input listed {neither!r}"

    _delete_input(ctx, mc, alpha_arn)
    after = _wait(ctx, "deleted input still listed", lambda: _names(mc, stem), lambda n: n == [beta])
    assert after == [beta], f"after deleting alpha the stem filter listed {after!r}, expected {[beta]!r}"
    kept = mc.get_router_input(Arn=beta_arn)["RouterInput"]
    assert (kept["Name"], kept["State"]) == (beta, "STANDBY"), f"sibling input read back as {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
