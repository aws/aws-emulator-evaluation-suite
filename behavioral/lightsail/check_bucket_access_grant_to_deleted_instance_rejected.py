"""bucket-access-grant-to-deleted-instance-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-access-grant-to-deleted-instance-rejected"
GROUP = "access"
SERVICES = ["lightsail"]

_RUNNING_BUDGET_S = 300
_NOT_READY = "Bucket is not ready yet. Please try again later."


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 1 s to 10 s; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _instance_state(ls, name: str) -> str | None:
    """The instance's state name, or None once it is not found."""
    try:
        return ls.get_instance(instanceName=name)["instance"]["state"]["name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _granted(ls, bucket: str) -> list[str]:
    """Names of the resources the bucket reports as receiving access."""
    b = ls.get_buckets(bucketName=bucket, includeConnectedResources=True)["buckets"][0]
    return sorted(r["name"] for r in b.get("resourcesReceivingAccess", []))


def _with_settle_retry(fn, message: str, what: str):
    """Call ``fn``, retrying an InvalidInputException carrying ``message``; at most 8 tries."""
    pause = 2.0
    for _ in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or err.get("Message") != message:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"{what} still answered {message!r} after 8 tries")


def _delete_bucket(ls, bucket: str) -> None:
    """Delete the bucket, waiting out the conflict a just-changed bucket answers with."""
    try:
        _with_settle_retry(
            lambda: ls.delete_bucket(bucketName=bucket, forceDelete=True),
            "A conflicting conditional operation is currently in progress against this resource. "
            "Please try again later.",
            f"deleting bucket {bucket}",
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _delete_instance(ls, name: str) -> None:
    """Delete the instance unless it is already gone, then wait until it reads not found."""
    try:
        ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _poll(lambda: _instance_state(ls, name), lambda s: s is None, 240.0, f"instance {name} gone")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting an instance that a bucket grants access to drops it from the bucket's connected
    resources, and a new grant naming the deleted instance is refused as not found.
    """
    ls = ctx.client("lightsail")
    bucket = ctx.unique_name("sim2real-behav-lsgrant-")
    instance = ctx.unique_name("sim2real-behav-lsgrantee-")
    tag = [{"key": "sim2real", "value": CHECK}]

    bundles = [b for b in ls.get_bucket_bundles()["bundles"] if b["isActive"]]
    assert bundles, "no active bucket bundle is offered"
    ls.create_bucket(bucketName=bucket, bundleId=min(bundles, key=lambda b: b["price"])["bundleId"], tags=tag)
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(ls, b))

    zone = ls.get_regions(includeAvailabilityZones=True)
    zones = sorted(
        z["zoneName"] for r in zone["regions"] if r["name"] == ctx.region
        for z in r["availabilityZones"] if z["state"] == "available"
    )
    assert zones, f"no available zone listed for {ctx.region!r}"
    ls.create_instances(
        instanceNames=[instance], availabilityZone=zones[0], blueprintId="amazon_linux_2023",
        bundleId="nano_3_0", tags=tag,
    )
    ctx.on_cleanup(lambda n=instance: _delete_instance(ls, n))
    _poll(lambda: _instance_state(ls, instance), lambda s: s == "running",
          _RUNNING_BUDGET_S, f"instance {instance} running")
    ls.put_instance_public_ports(instanceName=instance, portInfos=[])

    _poll(lambda: ls.get_buckets(bucketName=bucket)["buckets"][0]["state"]["code"],
          lambda c: c == "OK", 120.0, f"bucket {bucket} OK")
    _with_settle_retry(
        lambda: ls.set_resource_access_for_bucket(resourceName=instance, bucketName=bucket, access="allow"),
        _NOT_READY, f"granting {instance} access",
    )
    listed = _poll(lambda: _granted(ls, bucket), lambda names: instance in names, 60.0,
                   f"{instance} among the bucket's connected resources")
    assert listed == [instance], f"the bucket lists {listed!r} as receiving access, expected only the instance"

    ls.delete_instance(instanceName=instance, forceDeleteAddOns=True)
    _poll(lambda: _instance_state(ls, instance), lambda s: s is None, 180.0, f"instance {instance} gone")
    _poll(lambda: _granted(ls, bucket), lambda names: names == [], 120.0,
          "the deleted instance dropped from the bucket's connected resources")

    code, message = _refused(
        lambda: ls.set_resource_access_for_bucket(resourceName=instance, bucketName=bucket, access="allow")
    )
    got = (code, message.replace(instance, "<name>"))
    assert got == ("NotFoundException", "Requested resource not found: {<name>}"), (
        f"a grant naming the deleted instance was answered {got!r}"
    )
    after = _granted(ls, bucket)
    assert after == [], f"after the refused grant the bucket lists {after!r} as receiving access"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
