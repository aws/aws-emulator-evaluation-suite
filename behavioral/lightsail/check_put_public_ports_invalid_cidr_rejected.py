"""put-public-ports-invalid-cidr-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "put-public-ports-invalid-cidr-rejected"
GROUP = "instance-ports"
SERVICES = ["lightsail"]

_TAG = {"key": "sim2real", "value": "put-public-ports-invalid-cidr-rejected"}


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


def _error(fn):
    """(code, message) of the refusal fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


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


def _open(ls, name: str) -> set:
    """(protocol, fromPort, toPort, cidrs) of every open port state of the instance."""
    states = ls.get_instance_port_states(instanceName=name)["portStates"]
    return {
        (p["protocol"], p["fromPort"], p["toPort"], tuple(sorted(p.get("cidrs", []))))
        for p in states if p["state"] == "open"
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutInstancePublicPorts naming a /33 IPv4 CIDR is refused with InvalidInputException and leaves
    the open port set as the accepted /24 request beside it set it.
    """
    ls = ctx.client("lightsail")
    zone = _zone(ls, ctx.region)
    key_name = ctx.unique_name("sim2real-behav-ls-key-")
    name = ctx.unique_name("sim2real-behav-ls-cidr-")

    ls.import_key_pair(keyPairName=key_name, publicKeyBase64=_public_key())
    ctx.on_cleanup(_drop(lambda: ls.delete_key_pair(keyPairName=key_name), "NotFoundException"))
    _running(ctx, ls, zone, key_name, name)

    good = {"fromPort": 2222, "toPort": 2222, "protocol": "tcp", "cidrs": ["192.0.2.0/24"]}
    ls.put_instance_public_ports(instanceName=name, portInfos=[good])
    opened = {("tcp", 2222, 2222, ("192.0.2.0/24",))}
    _until(ctx, lambda: _open(ls, name), lambda s: s == opened, f"{name} with port 2222 open")

    bad = dict(good, fromPort=3333, toPort=3333, cidrs=["192.0.2.0/33"])
    got = _error(lambda: ls.put_instance_public_ports(instanceName=name, portInfos=[bad]))
    assert got == ("InvalidInputException", '"192.0.2.0/33" is not a valid IPv4 CIDR format.'), (
        f"a /33 CIDR was answered with {got!r}"
    )
    after = _open(ls, name)
    assert after == opened, f"the refused put changed the open ports to {sorted(after)!r}"

    ls.put_instance_public_ports(instanceName=name, portInfos=[])
    _until(ctx, lambda: _open(ls, name), lambda s: s == set(), f"{name} with every port closed")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
