"""serverless-snapshot-duplicate-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-snapshot-duplicate-name-rejected"
GROUP = "serverless-snapshots"
SERVICES = ["elasticache"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_SNAPSHOT_BUSY = {"creating", "exporting", "copying", "deleting"}


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _budget(ctx, floor_s: float, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 120))


def _wait(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _cache_status(ec, name: str) -> str:
    try:
        caches = ec.describe_serverless_caches(ServerlessCacheName=name)["ServerlessCaches"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServerlessCacheNotFoundFault":
            return "gone"
        raise
    return caches[0]["Status"]


def _snapshot_status(ec, name: str) -> str:
    try:
        snaps = ec.describe_serverless_cache_snapshots(ServerlessCacheSnapshotName=name)[
            "ServerlessCacheSnapshots"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServerlessCacheSnapshotNotFoundFault":
            return "gone"
        raise
    return snaps[0]["Status"]


def _delete_snapshot(ctx, ec, name: str) -> None:
    _wait(lambda: _snapshot_status(ec, name), lambda s: s not in _SNAPSHOT_BUSY,
          f"snapshot {name} settled", _budget(ctx, 60, 1200))
    if _snapshot_status(ec, name) != "gone":
        _teardown(lambda: ec.delete_serverless_cache_snapshot(ServerlessCacheSnapshotName=name),
                  "ServerlessCacheSnapshotNotFoundFault")()
    _wait(lambda: _snapshot_status(ec, name), lambda s: s == "gone",
          f"snapshot {name} deleted", _budget(ctx, 60, 900))


def _delete_cache(ctx, ec, name: str) -> None:
    _wait(lambda: _cache_status(ec, name), lambda s: s in ("available", "create-failed", "gone"),
          f"cache {name} settled", _budget(ctx, 60, 1200))
    if _cache_status(ec, name) != "gone":
        _teardown(lambda: ec.delete_serverless_cache(ServerlessCacheName=name),
                  "ServerlessCacheNotFoundFault")()
    _wait(lambda: _cache_status(ec, name), lambda s: s == "gone",
          f"cache {name} deleted", _budget(ctx, 60, 1500))


def _delete_network(ctx, ec2, vpc_id: str, subnet_ids: list[str]) -> None:
    """Delete the subnets and VPC once no network interface remains in the VPC."""
    _wait(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"],
        lambda enis: enis == [], f"network interfaces released from {vpc_id}",
        _budget(ctx, 60, 900),
    )
    for sid in subnet_ids:
        _teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")()
    _teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")()


def _cache_snapshots(ec, cache: str) -> list[dict]:
    return [
        s for page in ec.get_paginator("describe_serverless_cache_snapshots").paginate(
            ServerlessCacheName=cache)
        for s in page["ServerlessCacheSnapshots"]
    ]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A serverless cache snapshot name already taken is refused with
    ServerlessCacheSnapshotAlreadyExistsFault and the original snapshot is left as it was, while a
    fresh name on the same cache is accepted.
    """
    ec = ctx.client("elasticache")
    ec2 = ctx.client("ec2")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"a serverless cache needs subnets in two zones; available: {zones!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.43.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}]
    )["Vpc"]["VpcId"]
    subnet_ids: list[str] = []
    ctx.on_cleanup(lambda: _delete_network(ctx, ec2, vpc_id, subnet_ids))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.43.{i + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
        )["Subnet"]["SubnetId"]
        subnet_ids.append(sid)
        assert sid.startswith("subnet-"), f"CreateSubnet returned id {sid!r}"

    cache = ctx.unique_name("sim2real-behav-sc-")
    created = ec.create_serverless_cache(
        ServerlessCacheName=cache, Engine="valkey", SubnetIds=subnet_ids,
        CacheUsageLimits={"DataStorage": {"Maximum": 1, "Unit": "GB"},
                          "ECPUPerSecond": {"Maximum": 1000}},
        Tags=_TAG,
    )["ServerlessCache"]
    ctx.on_cleanup(lambda: _delete_cache(ctx, ec, cache), holds_earlier=True)
    assert created["ARN"].startswith("arn:") and created["ARN"].endswith(f":serverlesscache:{cache}"), (
        f"serverless cache ARN has an unexpected shape: {created['ARN']!r}"
    )
    status = _wait(lambda: _cache_status(ec, cache), lambda s: s in ("available", "create-failed"),
                   f"cache {cache} available", _budget(ctx, 120, 1200))
    assert status == "available", f"serverless cache ended {status!r}, expected 'available'"

    snap = ctx.unique_name("sim2real-behav-scs-")
    first = ec.create_serverless_cache_snapshot(
        ServerlessCacheSnapshotName=snap, ServerlessCacheName=cache, Tags=_TAG
    )["ServerlessCacheSnapshot"]
    ctx.on_cleanup(lambda: _delete_snapshot(ctx, ec, snap))
    assert first["ARN"].startswith("arn:") and first["ARN"].endswith(
        f":serverlesscachesnapshot:{snap}"), f"snapshot ARN has an unexpected shape: {first['ARN']!r}"
    status = _wait(lambda: _snapshot_status(ec, snap), lambda s: s not in _SNAPSHOT_BUSY,
                   f"snapshot {snap} available", _budget(ctx, 120, 1200))
    assert status == "available", f"snapshot ended {status!r}, expected 'available'"
    before = ec.describe_serverless_cache_snapshots(ServerlessCacheSnapshotName=snap)[
        "ServerlessCacheSnapshots"][0]

    refused = _refusal(lambda: ec.create_serverless_cache_snapshot(
        ServerlessCacheSnapshotName=snap, ServerlessCacheName=cache, Tags=_TAG))
    want = ("ServerlessCacheSnapshotAlreadyExistsFault",
            "A serverless cache snapshot with the specified name already exists. "
            "Please choose a different name.", 400)
    assert refused == want, f"reusing a snapshot name was refused with {refused!r}, expected {want!r}"

    after = _cache_snapshots(ec, cache)
    assert [s["ServerlessCacheSnapshotName"] for s in after] == [snap], (
        f"after the refused duplicate the cache lists {[s['ServerlessCacheSnapshotName'] for s in after]!r}"
    )
    for key in ("ARN", "CreateTime", "Status"):
        assert after[0].get(key) == before.get(key), (
            f"the original snapshot's {key} changed from {before.get(key)!r} to {after[0].get(key)!r}"
        )

    fresh = ctx.unique_name("sim2real-behav-scs-")
    second = ec.create_serverless_cache_snapshot(
        ServerlessCacheSnapshotName=fresh, ServerlessCacheName=cache, Tags=_TAG
    )["ServerlessCacheSnapshot"]
    ctx.on_cleanup(lambda: _delete_snapshot(ctx, ec, fresh))
    assert second["ServerlessCacheSnapshotName"] == fresh, f"fresh-name create answered {second!r}"
    status = _wait(lambda: _snapshot_status(ec, fresh), lambda s: s not in _SNAPSHOT_BUSY,
                   f"snapshot {fresh} available", _budget(ctx, 120, 1200))
    assert status == "available", f"fresh-name snapshot ended {status!r}, expected 'available'"
    names = sorted(s["ServerlessCacheSnapshotName"] for s in _cache_snapshots(ec, cache))
    assert names == sorted([snap, fresh]), f"the cache lists snapshots {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
