"""wireless-gateway-duplicate-eui-rejected-until-holder-deleted."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wireless-gateway-duplicate-eui-rejected-until-holder-deleted"
GROUP = "wireless-gateway-eui-uniqueness"
SERVICES = ["iotwireless"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_GONE = "ResourceNotFoundException"
_CLAIMED = re.compile(r"^Cannot complete the step because resource already exists, "
                      r"with resource type WirelessGateway, resource Id [0-9a-f]{16}$")
_NO_RESOURCE = re.compile(r"^Resource [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12} not found$")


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


def _refused_as_gone(ctx, fn, what: str) -> tuple[str, str]:
    """Repeat ``fn`` until it is refused as not found; the (code, message) of that refusal."""

    def attempt() -> tuple[str, str]:
        try:
            return "", repr(fn())
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")

    return _until(ctx, attempt, lambda r: r[0] == _GONE, what)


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


def _holders(iw, eui: str) -> list[str]:
    """Ids of every listed gateway whose GatewayEui is ``eui``, read across every page."""
    ids: list[str] = []
    token = None
    for _ in range(100):
        page = iw.list_wireless_gateways(**({"NextToken": token} if token else {}))
        ids += [e["Id"] for e in page["WirelessGatewayList"]
                if (e.get("LoRaWAN") or {}).get("GatewayEui") == eui]
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("ListWirelessGateways kept returning a NextToken after 100 pages")


def _create(iw, name: str, eui: str) -> dict:
    return iw.create_wireless_gateway(
        Name=name,
        LoRaWAN={"GatewayEui": eui, "RfRegion": "US915"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        ClientRequestToken=str(uuid.uuid4()),
    )


def _create_owned(ctx, iw, name: str, eui: str) -> dict:
    out = _create(iw, name, eui)
    ctx.on_cleanup(_teardown(lambda g=out["Id"]: iw.delete_wireless_gateway(Id=g), _GONE))
    assert _UUID.match(out["Id"]), f"CreateWirelessGateway Id is not a UUID: {out['Id']!r}"
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second gateway with a GatewayEui a live gateway holds is refused with ConflictException;
    once the holder is deleted it reads and updates as not found and the GatewayEui is free again.
    """
    iw = ctx.client("iotwireless")
    prefix = ctx.unique_name("sim2real-gweui-")
    eui = uuid.uuid4().hex[:16]
    neighbour = f"{eui[:-1]}{'0' if eui[-1] != '0' else '1'}"

    holder = _create_owned(ctx, iw, f"{prefix}-a", eui)["Id"]
    control = _create_owned(ctx, iw, f"{prefix}-n", neighbour)["Id"]
    assert control != holder, "two gateways with different GatewayEui values share one Id"

    def duplicate():
        out = _create(iw, f"{prefix}-b", eui)
        ctx.on_cleanup(_teardown(lambda g=out["Id"]: iw.delete_wireless_gateway(Id=g), _GONE))
        return out

    code, message = _refusal(duplicate)
    assert code == "ConflictException" and _CLAIMED.match(message), (
        f"creating a second gateway with a claimed GatewayEui gave {code!r}: {message.replace(eui, '<eui>')!r}"
    )
    held = _until(ctx, lambda: _holders(iw, eui), lambda ids: holder in ids,
                  "the holder appearing in the list")
    assert held == [holder], f"the claimed GatewayEui is listed on {len(held)} gateways, expected only its holder"
    by_eui = iw.get_wireless_gateway(Identifier=eui, IdentifierType="GatewayEui")
    assert by_eui["Id"] == holder, "read by the claimed GatewayEui resolved a gateway other than its holder"

    iw.delete_wireless_gateway(Id=holder)
    got = _refused_as_gone(
        ctx, lambda: iw.get_wireless_gateway(Identifier=holder, IdentifierType="WirelessGatewayId"),
        "the deleted gateway reading as not found")
    assert got == (_GONE, "Wireless Gateway doesn't exist"), f"reading the deleted gateway gave {got!r}"
    got = _refused_as_gone(ctx, lambda: iw.update_wireless_gateway(Id=holder, Description="after delete"),
                           "the deleted gateway refusing an update")
    assert got == (_GONE, "wireless gateway doesn't exist"), (
        f"updating the deleted gateway gave {got!r}"
    )
    code, message = _refused_as_gone(ctx, lambda: iw.delete_wireless_gateway(Id=holder),
                                     "the deleted gateway refusing a second delete")
    assert _NO_RESOURCE.match(message), (
        f"deleting the deleted gateway again gave {code!r} with a message not of the form "
        f"'Resource <gateway id> not found': {message.replace(holder, '<gateway id>')!r}"
    )

    reused = _create_owned(ctx, iw, f"{prefix}-c", eui)["Id"]
    assert reused != holder, "the gateway created on the freed GatewayEui reused the deleted Id"
    by_eui = _until(ctx, lambda: iw.get_wireless_gateway(Identifier=eui, IdentifierType="GatewayEui"),
                    lambda r: r.get("Id") == reused, "read by the freed GatewayEui resolving the new gateway")
    assert by_eui["LoRaWAN"]["GatewayEui"] == eui, f"new gateway reports GatewayEui {by_eui['LoRaWAN']!r}"
    still = iw.get_wireless_gateway(Identifier=control, IdentifierType="WirelessGatewayId")
    assert still["LoRaWAN"]["GatewayEui"] == neighbour, (
        f"the neighbouring gateway now reports GatewayEui {still['LoRaWAN'].get('GatewayEui')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
