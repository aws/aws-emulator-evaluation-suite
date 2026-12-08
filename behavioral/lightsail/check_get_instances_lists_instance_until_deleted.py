"""get-instances-lists-instance-until-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "get-instances-lists-instance-until-deleted"
GROUP = "instances"
SERVICES = ["lightsail"]

_TAG = {"key": "sim2real", "value": "get-instances-lists-instance-until-deleted"}
_NOT_FOUND = "The Instance does not exist: {name}"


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


def _listed(ls) -> dict:
    """Every instance GetInstances returns across all pages, by name."""
    found, token = {}, None
    for _ in range(50):
        page = ls.get_instances(**({"pageToken": token} if token else {}))
        for inst in page.get("instances", []):
            found[inst["name"]] = inst
        token = page.get("nextPageToken")
        if not token:
            return found
    raise AssertionError("GetInstances kept returning a nextPageToken after 50 pages")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetInstances lists a created instance with the blueprint, bundle, key pair, zone and tags it
    was created with and the same ARN GetInstance reports, and stops listing it once it is deleted.
    """
    ls = ctx.client("lightsail")
    zone = _zone(ls, ctx.region)
    key_name = ctx.unique_name("sim2real-behav-ls-key-")
    name = ctx.unique_name("sim2real-behav-ls-list-")

    ls.import_key_pair(keyPairName=key_name, publicKeyBase64=_public_key())
    ctx.on_cleanup(_drop(lambda: ls.delete_key_pair(keyPairName=key_name), "NotFoundException"))

    ls.create_instances(
        instanceNames=[name], availabilityZone=zone, blueprintId="amazon_linux_2023",
        bundleId="nano_3_0", keyPairName=key_name, tags=[_TAG],
    )
    ctx.on_cleanup(_drop(lambda: ls.delete_instance(instanceName=name), "NotFoundException"))

    own = _until(
        ctx, lambda: ls.get_instance(instanceName=name)["instance"],
        lambda i: i["state"]["name"] == "running", f"instance {name} running",
    )
    ls.put_instance_public_ports(instanceName=name, portInfos=[])
    assert own["arn"].startswith(f"arn:aws:lightsail:{ctx.region}:{ctx.account}:Instance/"), (
        f"GetInstance ARN has the wrong form: {own['arn']!r}"
    )

    listed = _until(ctx, lambda: _listed(ls), lambda m: name in m, f"{name} in GetInstances")[name]
    seen = {
        "arn": listed["arn"], "blueprintId": listed["blueprintId"], "bundleId": listed["bundleId"],
        "sshKeyName": listed.get("sshKeyName"), "zone": listed["location"]["availabilityZone"],
        "region": listed["location"]["regionName"], "resourceType": listed["resourceType"],
        "state": listed["state"]["name"], "tags": listed.get("tags"),
    }
    want = {
        "arn": own["arn"], "blueprintId": "amazon_linux_2023", "bundleId": "nano_3_0",
        "sshKeyName": key_name, "zone": zone, "region": ctx.region, "resourceType": "Instance",
        "state": "running", "tags": [_TAG],
    }
    assert seen == want, f"GetInstances entry {seen!r} differs from {want!r}"

    ls.delete_instance(instanceName=name)
    _until(ctx, lambda: _listed(ls), lambda m: name not in m, f"{name} gone from GetInstances")
    code, message = _error(lambda: ls.get_instance(instanceName=name))
    assert code == "NotFoundException", f"GetInstance on the deleted instance answered {code!r}"
    assert message == _NOT_FOUND.format(name=name), (
        f"GetInstance on the deleted instance gave the message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
