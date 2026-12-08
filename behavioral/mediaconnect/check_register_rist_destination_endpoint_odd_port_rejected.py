"""register-rist-destination-endpoint-odd-port-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-rist-destination-endpoint-odd-port-rejected"
GROUP = "endpoints"
SERVICES = ["mediaconnect"]

_EVEN_PORT = 65530


def _wait_s(ctx, cap: float) -> float:
    """A wait bounded by what the runner leaves this check, with a floor."""
    left = ctx.time_left()
    return max(20.0, min(cap, (left if left is not None else cap) - 30.0))


def _refusal(ctx, mc, fn):
    """(code, message) of the ClientError ``fn`` raises; a success is deregistered and fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    ctx.on_cleanup(lambda a=result["DestinationEndpoint"]["Arn"]: _deregister(mc, a, 120.0))
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _listed(mc, name: str) -> list:
    """Endpoints whose name contains ``name``, over every page."""
    found: list = []
    kwargs: dict = {"Filters": [{"NameContains": [name]}]}
    for _ in range(20):
        page = mc.list_destination_endpoints(**kwargs)
        found.extend(page["DestinationEndpoints"])
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"listing under {name!r} did not end within 20 pages")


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


def _register(mc, name: str, port: int):
    return mc.register_destination_endpoint(
        Configuration={
            "Standard": {
                "Name": name,
                "ProtocolConfiguration": {
                    "Rist": {"DestinationAddress": "192.0.2.40", "DestinationIngestPort": port}
                },
                "DestinationNetworkingConfiguration": {
                    "Public": {"DestinationAllowRules": [{"Cidr": "192.0.2.0/24"}]}
                },
            }
        },
        Tags={"sim2real": CHECK},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RIST destination ingest port must be even: 65530 registers, and its odd neighbour 65531 is
    refused with BadRequestException, leaving no endpoint under the refused name.
    """
    mc = ctx.client("mediaconnect")
    kept = ctx.unique_name("sim2real-behav-mcport-")
    refused = ctx.unique_name("sim2real-behav-mcport-")

    started = time.monotonic()
    arn = _register(mc, kept, _EVEN_PORT)["DestinationEndpoint"]["Arn"]
    ctx.on_cleanup(lambda a=arn: _deregister(mc, a, 120.0))

    deadline = started + _wait_s(ctx, 120.0)
    while not [e for e in _listed(mc, kept) if e["Arn"] == arn]:
        assert time.monotonic() < deadline, f"the endpoint registered at port {_EVEN_PORT} never listed"
        time.sleep(1)
    latency = time.monotonic() - started
    stored = mc.get_destination_endpoint(Arn=arn)["DestinationEndpoint"]
    port = stored["Configuration"]["Standard"]["ProtocolConfiguration"]["Rist"]["DestinationIngestPort"]
    assert port == _EVEN_PORT, f"the even port read back as {port!r}"

    code, message = _refusal(ctx, mc, lambda: _register(mc, refused, _EVEN_PORT + 1))
    assert code == "BadRequestException", f"port {_EVEN_PORT + 1} answered {code}: {message!r}"
    assert message == "Validation failed:\nDestinationIngestPort must be an even number.", (
        f"port {_EVEN_PORT + 1} refusal message was {message!r}"
    )

    # Hold the absence for three times the control's own listing latency, at least 10 s.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    seen: list = []
    while time.monotonic() < window_end:
        seen = _listed(mc, refused)
        if seen:
            break
        time.sleep(1)
    for leaked in seen:
        ctx.on_cleanup(lambda a=leaked["Arn"]: _deregister(mc, a, 120.0))
    assert seen == [], f"a refused registration left endpoints listed: {[e['Name'] for e in seen]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
