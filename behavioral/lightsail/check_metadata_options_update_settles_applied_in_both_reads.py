"""metadata-options-update-settles-applied-in-both-reads."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "metadata-options-update-settles-applied-in-both-reads"
GROUP = "instance-metadata"
SERVICES = ["lightsail"]

_TAG = {"key": "sim2real", "value": "metadata-options-update-settles-applied-in-both-reads"}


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


def _metadata(ls, name: str) -> dict:
    return ls.get_instance(instanceName=name)["instance"]["metadataOptions"]


def _listed_metadata(ls, name: str):
    """metadataOptions of the named instance as GetInstances reports it, or None if unlisted."""
    token = None
    for _ in range(50):
        page = ls.get_instances(**({"pageToken": token} if token else {}))
        for inst in page.get("instances", []):
            if inst["name"] == name:
                return inst["metadataOptions"]
        token = page.get("nextPageToken")
        if not token:
            return None
    raise AssertionError("GetInstances kept returning a nextPageToken after 50 pages")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateInstanceMetadataOptions on a running instance settles to applied with the new hop limit
    and disabled endpoint in GetInstance and GetInstances, keeping the token setting it did not name.
    """
    ls = ctx.client("lightsail")
    zone = _zone(ls, ctx.region)
    key_name = ctx.unique_name("sim2real-behav-ls-key-")
    name = ctx.unique_name("sim2real-behav-ls-imds-")

    ls.import_key_pair(keyPairName=key_name, publicKeyBase64=_public_key())
    ctx.on_cleanup(_drop(lambda: ls.delete_key_pair(keyPairName=key_name), "NotFoundException"))
    _running(ctx, ls, zone, key_name, name)

    before = _until(ctx, lambda: _metadata(ls, name), lambda m: m["state"] == "applied",
                    f"{name} metadata options applied")
    assert before["httpEndpoint"] == "enabled" and before["httpPutResponseHopLimit"] != 1, (
        f"the starting metadata options already match the update: {before!r}"
    )

    op = ls.update_instance_metadata_options(
        instanceName=name, httpPutResponseHopLimit=1, httpEndpoint="disabled"
    )["operation"]
    assert (op["operationType"], op["resourceName"], op["resourceType"]) == (
        "UpdateInstanceMetadataOptions", name, "Instance"
    ), f"the update returned an operation for something else: {op!r}"

    # The read can still show the previous applied values before it turns pending.
    want = dict(before, httpPutResponseHopLimit=1, httpEndpoint="disabled")
    after = _until(ctx, lambda: _metadata(ls, name), lambda m: m == want,
                   f"GetInstance metadata options equal to {want!r}")
    assert after["state"] == "applied", f"GetInstance metadata options settled as {after!r}"

    listed = _until(ctx, lambda: _listed_metadata(ls, name), lambda m: m == want,
                    f"GetInstances metadata options equal to {want!r}")
    assert listed["httpTokens"] == before["httpTokens"], (
        f"GetInstances reports a token setting the update did not name: {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
