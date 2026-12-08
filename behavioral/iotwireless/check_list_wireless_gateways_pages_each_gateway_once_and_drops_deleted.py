"""list-wireless-gateways-pages-each-gateway-once-and-drops-deleted."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-wireless-gateways-pages-each-gateway-once-and-drops-deleted"
GROUP = "wireless-gateway-listing"
SERVICES = ["iotwireless"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _walk(iw, page_size: int | None, wanted: set[str] | None = None) -> tuple[list[dict], int]:
    """Listed gateways in page order and the largest page seen; with ``wanted`` the walk stops
    once every one of those ids has appeared, so other gateways in the account cost no pages.
    """
    entries: list[dict] = []
    largest = 0
    token = None
    for _ in range(100):
        args = {"MaxResults": page_size} if page_size else {}
        if token:
            args["NextToken"] = token
        page = iw.list_wireless_gateways(**args)
        batch = page["WirelessGatewayList"]
        entries.extend(batch)
        largest = max(largest, len(batch))
        token = page.get("NextToken")
        if not token or (wanted is not None and wanted <= {e.get("Id") for e in entries}):
            return entries, largest
    raise AssertionError("ListWirelessGateways kept returning a NextToken after 100 pages")


def _until(ctx, read, done, what: str):
    """Re-read until ``done(result)`` holds, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left or 120.0) - 30.0))
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {result!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListWirelessGateways pages of one entry return each created gateway exactly once with its
    created fields, and after one is deleted it leaves the list while the others stay.
    """
    iw = ctx.client("iotwireless")
    prefix = ctx.unique_name("sim2real-gwlist-")
    made: dict[str, tuple[str, str, str]] = {}
    for n in range(3):
        name, eui = f"{prefix}-{n}", uuid.uuid4().hex[:16]
        out = iw.create_wireless_gateway(
            Name=name,
            LoRaWAN={"GatewayEui": eui, "RfRegion": "EU868"},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
            ClientRequestToken=str(uuid.uuid4()),
        )
        ctx.on_cleanup(_teardown(lambda g=out["Id"]: iw.delete_wireless_gateway(Id=g),
                                 "ResourceNotFoundException"))
        assert _UUID.match(out["Id"]), f"CreateWirelessGateway Id is not a UUID: {out['Id']!r}"
        arn_shape = rf"^arn:aws[a-z-]*:iotwireless:{ctx.region}:{ctx.account}:WirelessGateway/{out['Id']}$"
        assert re.match(arn_shape, out["Arn"]), (
            f"CreateWirelessGateway Arn has service/region {out['Arn'].split(':')[2:4]!r}, expected {arn_shape!r}"
        )
        made[out["Id"]] = (name, eui, out["Arn"])
    own = set(made)

    def own_entries(entries):
        return [e for e in entries if e.get("Id") in own]

    entries, largest = _until(ctx, lambda: _walk(iw, 1, own),
                              lambda r: {e["Id"] for e in own_entries(r[0])} == own,
                              "every created gateway appearing in the one-per-page walk")
    assert largest == 1, f"MaxResults=1 returned a page of {largest} gateways"
    seen = [e["Id"] for e in own_entries(entries)]
    assert sorted(seen) == sorted(own), (
        f"one-per-page walk listed the 3 created gateways {len(seen)} times in all"
    )
    for e in own_entries(entries):
        name, eui, arn = made[e["Id"]]
        got = (e.get("Name"), e["LoRaWAN"].get("GatewayEui"), e["LoRaWAN"].get("RfRegion"), e.get("Arn") == arn)
        assert got == (name, eui, "EU868", True), f"list entry is {got!r}, created {(name, eui, 'EU868')!r}"

    gone = sorted(own)[0]
    iw.delete_wireless_gateway(Id=gone)
    rest = own - {gone}
    after, _ = _until(ctx, lambda: _walk(iw, None),
                      lambda r: {e["Id"] for e in own_entries(r[0])} == rest,
                      "the deleted gateway leaving the list with the other two remaining")
    assert len(own_entries(after)) == 2, f"after the delete the list holds {len(own_entries(after))} own entries"

    got = _refusal(lambda: iw.get_wireless_gateway(Identifier=gone, IdentifierType="WirelessGatewayId"))
    assert got == ("ResourceNotFoundException", "Wireless Gateway doesn't exist"), (
        f"reading the deleted gateway gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
