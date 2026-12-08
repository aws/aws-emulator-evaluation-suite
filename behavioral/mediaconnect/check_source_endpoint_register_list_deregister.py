"""source-endpoint-register-list-deregister."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'source-endpoint-register-list-deregister'
GROUP = 'source-endpoints'
SERVICES = ['mediaconnect']

_ARN = re.compile(r"^arn:aws[a-zA-Z-]*:mediaconnect:[a-z0-9-]+:[0-9]{12}:sourceEndpoint:[a-z0-9]{12}$")
_ALLOWED_CIDR = "198.51.100.0/24"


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(mc, name: str) -> list[dict]:
    """Every listed source endpoint whose name contains ``name``, across all pages."""
    found, token = [], None
    while True:
        kwargs = {"Filters": [{"NameContains": [name]}], "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = mc.list_source_endpoints(**kwargs)
        found.extend(page["SourceEndpoints"])
        token = page.get("NextToken")
        if not token:
            return found


def _poll(read, done, ctx, what: str, floor_s: float = 30.0):
    """Re-read until ``done(value)``; the wait is bounded by the time the check has left."""
    budget = max(floor_s, min(300.0, ctx.time_left() - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _deregister_and_wait(mc, ctx, arn: str) -> None:
    mc.deregister_source_endpoint(Arn=arn)

    def gone():
        try:
            mc.get_source_endpoint(Arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    _poll(gone, bool, ctx, f"source endpoint {arn} removed")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A registered standard source endpoint reads back with its settings, lists under a name
    filter, and once deregistered is absent from both the read and the listing.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/ug/registering-endpoint.html
    Reference: https://docs.aws.amazon.com/mediaconnect/latest/ug/deregistering-endpoint.html
    """
    mc = ctx.client("mediaconnect")
    name = ctx.unique_name("sim2real-behav-srcep-")
    config = {
        "Standard": {
            "Name": name,
            "SourceNetworkingConfiguration": {
                "Public": {"SourceAllowRules": [{"Cidr": _ALLOWED_CIDR}]}
            },
            "ProtocolConfiguration": {
                "Rtp": {"DestinationIngestPort": 5000, "ForwardErrorCorrectionState": "DISABLED"}
            },
        }
    }
    created = mc.register_source_endpoint(
        Configuration=config,
        Description="rtp sender for a registry round trip",
        Tags={"sim2real": CHECK},
    )["SourceEndpoint"]
    arn = created["Arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _deregister_and_wait(mc, ctx, a), "NotFoundException"))
    assert _ARN.match(arn), f"registered ARN has an unexpected shape: {arn!r}"
    assert arn.endswith(":sourceEndpoint:" + created["Id"]), (
        f"the ARN {arn!r} does not end in the endpoint id {created['Id']!r}"
    )
    assert created["Name"] == name, f"registered name is {created['Name']!r}, expected {name!r}"
    assert created["SourceType"] == "STANDARD", f"source type is {created['SourceType']!r}"
    assert created["RegionName"] == ctx.region, (
        f"regionName defaulted to {created['RegionName']!r}, expected the caller's {ctx.region!r}"
    )

    got = _poll(
        lambda: mc.get_source_endpoint(Arn=arn)["SourceEndpoint"],
        lambda ep: ep["RegistrationState"] not in ("REGISTERING",),
        ctx,
        "a settled registration state",
    )
    assert got["RegistrationState"] == "REGISTERED", (
        f"registration settled at {got['RegistrationState']!r}: {got.get('Messages')!r}"
    )
    assert got["ConnectionState"] == "DISCONNECTED", (
        f"an unconnected endpoint reports {got['ConnectionState']!r}"
    )
    assert got["ConnectedDestinations"] == [], (
        f"an unconnected endpoint lists destinations {got['ConnectedDestinations']!r}"
    )
    assert got["ResourceShareOwnership"] == "OWNED", (
        f"own endpoint reports ownership {got['ResourceShareOwnership']!r}"
    )
    assert got["Description"] == "rtp sender for a registry round trip", (
        f"description read back as {got['Description']!r}"
    )
    assert got["Tags"] == {"sim2real": CHECK}, f"tags read back as {got['Tags']!r}"
    std = got["Configuration"]["Standard"]
    assert std["ProtocolConfiguration"]["Rtp"] == {
        "DestinationIngestPort": 5000, "ForwardErrorCorrectionState": "DISABLED"
    }, f"RTP settings read back as {std['ProtocolConfiguration']!r}"
    assert std["SourceNetworkingConfiguration"]["Public"]["SourceAllowRules"] == [
        {"Cidr": _ALLOWED_CIDR}
    ], f"allow rules read back as {std['SourceNetworkingConfiguration']!r}"

    listed = _poll(lambda: _listed(mc, name), lambda rows: rows, ctx, "the endpoint in the listing")
    assert [row["Arn"] for row in listed] == [arn], (
        f"a name filter on {name!r} listed {[row['Arn'] for row in listed]!r}, expected only {arn!r}"
    )
    row = listed[0]
    assert (row["Name"], row["SourceType"], row["RegistrationState"]) == (
        name, "STANDARD", "REGISTERED"
    ), f"listed summary is {row!r}"
    assert row["ConnectedDestinationCount"] == 0, f"listed summary is {row!r}"

    out = mc.deregister_source_endpoint(Arn=arn)
    assert (out["Arn"], out["Name"]) == (arn, name), (
        f"deregister answered arn/name {out.get('Arn')!r}/{out.get('Name')!r}"
    )

    def read_gone():
        try:
            return mc.get_source_endpoint(Arn=arn)["SourceEndpoint"]["RegistrationState"]
        except ClientError as exc:
            return exc.response["Error"]["Code"]

    final = _poll(read_gone, lambda v: v == "NotFoundException", ctx, "the deregistered endpoint gone")
    assert final == "NotFoundException", f"deregistered endpoint reads {final!r}"
    remaining = _poll(lambda: _listed(mc, name), lambda rows: not rows, ctx, "an empty listing")
    assert remaining == [], f"deregistered endpoint still lists: {remaining!r}"

    code, msg = _error(lambda: mc.deregister_source_endpoint(Arn=arn))
    assert code == "NotFoundException", f"a second deregister gave {code!r}: {msg!r}"
    assert msg.replace(arn, "<arn>") == "Not found: <arn>", (
        f"a second deregister's message, the endpoint ARN masked, is {msg.replace(arn, '<arn>')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
