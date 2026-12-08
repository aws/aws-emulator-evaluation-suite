"""metadata-hop-limit-above-64-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "metadata-hop-limit-above-64-rejected"
GROUP = "instance-metadata"
SERVICES = ["lightsail"]

_TAG = {"key": "sim2real", "value": "metadata-hop-limit-above-64-rejected"}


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


def _metadata(ls, name: str) -> dict:
    return ls.get_instance(instanceName=name)["instance"]["metadataOptions"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metadata hop limit of 64 is accepted and applied while 65 is refused with InvalidInputException,
    and the refused update leaves the applied hop limit at 64.
    """
    ls = ctx.client("lightsail")
    zone = _zone(ls, ctx.region)
    key_name = ctx.unique_name("sim2real-behav-ls-key-")
    name = ctx.unique_name("sim2real-behav-ls-hop-")

    ls.import_key_pair(keyPairName=key_name, publicKeyBase64=_public_key())
    ctx.on_cleanup(_drop(lambda: ls.delete_key_pair(keyPairName=key_name), "NotFoundException"))
    _running(ctx, ls, zone, key_name, name)
    _until(ctx, lambda: _metadata(ls, name), lambda m: m["state"] == "applied",
           f"{name} metadata options applied")

    ls.update_instance_metadata_options(instanceName=name, httpPutResponseHopLimit=64)
    # The read can still show the previous applied values before it turns pending.
    at_limit = _until(
        ctx, lambda: _metadata(ls, name),
        lambda m: (m["state"], m["httpPutResponseHopLimit"]) == ("applied", 64),
        f"{name} hop limit 64 applied",
    )

    got = _error(lambda: ls.update_instance_metadata_options(
        instanceName=name, httpPutResponseHopLimit=65))
    assert got == (
        "InvalidInputException",
        "The HttpPutResponseHopLimit attribute must be a number between 1 and 64.",
    ), f"a hop limit of 65 was answered with {got!r}"

    kept = _until(ctx, lambda: _metadata(ls, name), lambda m: m["state"] == "applied",
                  f"{name} metadata options applied after the refusal")
    assert kept == at_limit, f"the refused update changed the metadata options to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
