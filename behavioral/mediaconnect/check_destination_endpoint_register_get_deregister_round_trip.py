"""destination-endpoint-register-get-deregister-round-trip."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "destination-endpoint-register-get-deregister-round-trip"
GROUP = "endpoints"
SERVICES = ["mediaconnect"]

_CONNECTION_STATES = {"CONNECTED", "DISCONNECTED", "CONNECTING", "DISCONNECTING"}
_OWNERSHIPS = {"OWNED", "CONSUMED"}
_ARN = re.compile(r"^arn:aws[a-zA-Z-]*:mediaconnect:([a-z0-9-]+):([0-9]{12}):destinationEndpoint:([a-z0-9]{12})$")


def _wait_s(ctx, cap: float) -> float:
    """A wait bounded by what the runner leaves this check, with a floor."""
    left = ctx.time_left()
    return max(20.0, min(cap, (left if left is not None else cap) - 30.0))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _read_until_gone(mc, arn: str, budget_s: float):
    """Poll GetDestinationEndpoint until it is refused; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = mc.get_destination_endpoint(Arn=arn)["DestinationEndpoint"]["RegistrationState"]
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still readable after {budget_s:.0f}s, state {state!r}")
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A registered standard RIST destination endpoint reads back REGISTERED with the protocol and
    network type AWS derives from its configuration; deregistering it answers its ARN and name,
    after which reads and a second deregister are refused as not found.
    """
    mc = ctx.client("mediaconnect")
    name = ctx.unique_name("sim2real-behav-mcdst-")
    description = "rist receiver for a registry round trip"

    created = mc.register_destination_endpoint(
        Description=description,
        Configuration={
            "Standard": {
                "Name": name,
                "ProtocolConfiguration": {
                    "Rist": {"DestinationAddress": "198.51.100.20", "DestinationIngestPort": 6000}
                },
                "DestinationNetworkingConfiguration": {
                    "Public": {"DestinationAllowRules": [{"Cidr": "198.51.100.0/24"}]}
                },
            }
        },
        Tags={"sim2real": CHECK},
    )["DestinationEndpoint"]
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _deregister(mc, a, 120.0))

    shape = _ARN.match(arn)
    assert shape, f"RegisterDestinationEndpoint returned an ARN of unexpected form: {arn!r}"
    assert shape.group(1) == ctx.region, f"ARN Region {shape.group(1)!r}, expected {ctx.region!r}"
    assert shape.group(2) == ctx.account, "ARN account is not the caller's account"
    assert created["Id"] == shape.group(3), (
        f"Id {created['Id']!r} is not the ARN's final segment {shape.group(3)!r}"
    )
    endpoint_id = created["Id"]
    assert created["Name"] == name, f"Name {created['Name']!r}, expected {name!r}"

    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        got = mc.get_destination_endpoint(Arn=arn)["DestinationEndpoint"]
        if got["RegistrationState"] != "REGISTERING":
            break
        assert time.monotonic() < deadline, "endpoint never left REGISTERING"
        time.sleep(2)
    assert got["RegistrationState"] == "REGISTERED", (
        f"registration settled in {got['RegistrationState']!r}, messages {got.get('Messages')!r}"
    )
    assert got["ConnectionState"] in _CONNECTION_STATES, (
        f"ConnectionState {got['ConnectionState']!r} is outside the declared set"
    )
    assert got["DestinationType"] == "STANDARD", f"DestinationType {got['DestinationType']!r}"
    assert got["RegionName"] == ctx.region, f"RegionName {got['RegionName']!r}, expected {ctx.region!r}"
    assert got["Description"] == description, f"Description {got['Description']!r}"
    assert got["Tags"] == {"sim2real": CHECK}, f"Tags {got['Tags']!r}"
    assert got["ResourceShareOwnership"] in _OWNERSHIPS, (
        f"ResourceShareOwnership {got['ResourceShareOwnership']!r} is outside the declared set"
    )
    standard = got["Configuration"]["Standard"]
    assert standard["Protocol"] == "RIST", (
        f"a Rist protocol configuration reads back Protocol {standard.get('Protocol')!r}"
    )
    assert standard["DestinationNetworkingType"] == "PUBLIC", (
        f"a Public networking configuration reads back {standard.get('DestinationNetworkingType')!r}"
    )
    assert standard["ProtocolConfiguration"]["Rist"] == {
        "DestinationAddress": "198.51.100.20",
        "DestinationIngestPort": 6000,
    }, f"Rist settings read back as {standard['ProtocolConfiguration']!r}"

    gone = mc.deregister_destination_endpoint(Arn=arn)
    assert gone["Arn"] == arn and gone["Name"] == name, (
        f"DeregisterDestinationEndpoint answered Arn/Name {gone.get('Arn')!r}/{gone.get('Name')!r}"
    )

    code, message = _read_until_gone(mc, arn, _wait_s(ctx, 120.0))
    assert code == "NotFoundException", f"a read after deregistering answered {code}: {message!r}"
    assert message.startswith("Not found: arn:") and message.endswith(f":destinationEndpoint:{endpoint_id}"), (
        f"not-found message was {message!r}"
    )

    code, message = _refusal(lambda: mc.deregister_destination_endpoint(Arn=arn))
    assert code == "NotFoundException", f"a second deregister answered {code}: {message!r}"
    assert message.startswith("Not found: arn:") and message.endswith(f":destinationEndpoint:{endpoint_id}"), (
        f"second deregister message was {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
