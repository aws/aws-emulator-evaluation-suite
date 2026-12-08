"""put-public-ports-replaces-open-port-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "put-public-ports-replaces-open-port-set"
GROUP = "instance-ports"
SERVICES = ["lightsail"]

_TAG = {"key": "sim2real", "value": "put-public-ports-replaces-open-port-set"}


def _public_key() -> str:
    """An OpenSSH public key from a fresh RSA key whose private half is never kept."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()


def _zone(ls, region: str) -> str:
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    here = [r for r in regions if r["name"] == region]
    assert here, f"GetRegions did not list {region!r}: {[r['name'] for r in regions]!r}"
    zones = sorted(z["zoneName"] for z in here[0]["availabilityZones"] if z["state"] == "available")
    assert zones, f"no available zone in {region!r}: {here[0]['availabilityZones']!r}"
    return zones[0]


def _drop(undo, gone: str):
    """Run undo(); only the resource's own not-found code counts as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise

    return run_undo


def _until(ctx, read, done, what: str, floor_s: float = 30.0):
    """Re-read until done(value); raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 60)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _running(ctx, ls, zone: str, key_name: str, name: str) -> dict:
    """Create a nano instance, close every public port once it runs, and return its record."""
    ls.create_instances(
        instanceNames=[name], availabilityZone=zone, blueprintId="amazon_linux_2023",
        bundleId="nano_3_0", keyPairName=key_name, tags=[_TAG],
    )
    ctx.on_cleanup(_drop(lambda: ls.delete_instance(instanceName=name), "NotFoundException"))
    inst = _until(
        ctx, lambda: ls.get_instance(instanceName=name)["instance"],
        lambda i: i["state"]["name"] == "running", f"instance {name} running",
    )
    ls.put_instance_public_ports(instanceName=name, portInfos=[])
    return inst


def _key(p: dict) -> tuple:
    """(protocol, fromPort, toPort, cidrs, ipv6Cidrs) of one port entry."""
    return (p["protocol"], p["fromPort"], p["toPort"], tuple(sorted(p.get("cidrs", []))),
            tuple(sorted(p.get("ipv6Cidrs", []))))


def _open(ls, name: str) -> set:
    """Every open port state GetInstancePortStates reports for the instance."""
    states = ls.get_instance_port_states(instanceName=name)["portStates"]
    return {_key(p) for p in states if p["state"] == "open"}


def _networking(ls, name: str) -> set:
    """Every port GetInstance reports under the instance's networking."""
    return {_key(p) for p in ls.get_instance(instanceName=name)["instance"]["networking"]["ports"]}


def _port(port: int, cidr: str) -> dict:
    return {"fromPort": port, "toPort": port, "protocol": "tcp", "cidrs": [cidr], "ipv6Cidrs": []}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutInstancePublicPorts replaces the instance's whole open port set: ports opened earlier and
    left out of the request close, and an empty list closes every port in both port reads.
    """
    ls = ctx.client("lightsail")
    zone = _zone(ls, ctx.region)
    key_name = ctx.unique_name("sim2real-behav-ls-key-")
    name = ctx.unique_name("sim2real-behav-ls-ports-")

    ls.import_key_pair(keyPairName=key_name, publicKeyBase64=_public_key())
    ctx.on_cleanup(_drop(lambda: ls.delete_key_pair(keyPairName=key_name), "NotFoundException"))
    _running(ctx, ls, zone, key_name, name)
    _until(ctx, lambda: _open(ls, name), lambda s: s == set(), f"{name} with every port closed")

    ls.open_instance_public_ports(instanceName=name, portInfo=_port(22, "198.51.100.0/24"))
    ls.open_instance_public_ports(instanceName=name, portInfo=_port(443, "192.0.2.0/24"))
    both = {("tcp", 22, 22, ("198.51.100.0/24",), ()), ("tcp", 443, 443, ("192.0.2.0/24",), ())}
    _until(ctx, lambda: _open(ls, name), lambda s: s == both, f"{name} with ports 22 and 443 open")

    op = ls.put_instance_public_ports(instanceName=name, portInfos=[_port(8443, "203.0.113.0/24")])
    assert (op["operation"]["operationType"], op["operation"]["resourceName"]) == (
        "PutInstancePublicPorts", name
    ), f"the put returned an operation for something else: {op['operation']!r}"
    only = {("tcp", 8443, 8443, ("203.0.113.0/24",), ())}
    replaced = _until(ctx, lambda: _open(ls, name), lambda s: 8443 in {p[1] for p in s},
                      f"{name} with port 8443 open")
    assert replaced == only, f"after the put the open ports are {sorted(replaced)!r}, expected {only!r}"
    shown = _until(ctx, lambda: _networking(ls, name), lambda s: 8443 in {p[1] for p in s},
                   f"{name} showing port 8443 in GetInstance")
    assert shown == only, f"after the put GetInstance shows ports {sorted(shown)!r}, expected {only!r}"

    ls.put_instance_public_ports(instanceName=name, portInfos=[])
    _until(ctx, lambda: _open(ls, name), lambda s: s == set(), f"{name} with every port closed again")
    ports = ls.get_instance(instanceName=name)["instance"]["networking"]["ports"]
    assert ports == [], f"GetInstance still reports ports after an empty put: {ports!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
