"""instance-snapshot-restores-new-instance."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-snapshot-restores-new-instance"
GROUP = "instance-snapshot"
SERVICES = ["lightsail"]

_BLUEPRINT = "amazon_linux_2023"
_BUNDLE = "nano_3_0"


def _budget_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(0.0, min(want, max(left - 90.0, left / 2)))


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _gone(get, not_found: str) -> None:
    for attempt in range(10):
        try:
            get()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("resource still readable after its delete")


def _delete_instance(ls, name: str) -> None:
    try:
        ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _gone(lambda: ls.get_instance(instanceName=name), "NotFoundException")


def _delete_snapshot(ls, name: str) -> None:
    try:
        ls.delete_instance_snapshot(instanceSnapshotName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _gone(lambda: ls.get_instance_snapshot(instanceSnapshotName=name), "NotFoundException")


def _state(ls, name: str) -> str:
    return ls.get_instance(instanceName=name)["instance"]["state"]["name"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A snapshot of a running instance records its source, restores into a new running instance
    of the same blueprint, and once deleted can no longer be read or restored from.

    Reference: https://docs.aws.amazon.com/lightsail/latest/userguide/lightsail-how-to-create-instance-from-snapshot.html
    """
    ls = ctx.client("lightsail")
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    zones = sorted(
        z["zoneName"]
        for r in regions
        if r["name"] == ctx.region
        for z in r.get("availabilityZones", [])
        if z.get("state") == "available"
    )
    assert zones, f"no available zone listed for {ctx.region!r}: {regions!r}"
    label = [{"key": "sim2real", "value": CHECK}]

    source = ctx.unique_name("sim2real-lssrc-")
    ls.create_instances(
        instanceNames=[source], availabilityZone=zones[0], blueprintId=_BLUEPRINT,
        bundleId=_BUNDLE, tags=label,
    )
    ctx.on_cleanup(lambda n=source: _delete_instance(ls, n))
    _poll(lambda: _state(ls, source), lambda s: s == "running", _budget_s(ctx, 600.0),
          "source instance state 'running'")

    snapshot = ctx.unique_name("sim2real-lssnap-")
    made = ls.create_instance_snapshot(instanceSnapshotName=snapshot, instanceName=source, tags=label)
    ctx.on_cleanup(lambda n=snapshot: _delete_snapshot(ls, n))
    kinds = sorted({o["operationType"] for o in made["operations"]})
    assert "CreateInstanceSnapshot" in kinds, f"CreateInstanceSnapshot answered operation types {kinds!r}"

    snap = _poll(
        lambda: ls.get_instance_snapshot(instanceSnapshotName=snapshot)["instanceSnapshot"],
        lambda s: s["state"] in ("available", "error"),
        _budget_s(ctx, 900.0),
        "snapshot state 'available'",
    )
    assert snap["state"] == "available", f"snapshot ended in state {snap['state']!r}"
    origin = (snap.get("fromInstanceName"), snap.get("fromBlueprintId"), snap.get("fromBundleId"))
    assert origin == (source, _BLUEPRINT, _BUNDLE), f"snapshot records its source as {origin!r}"

    listed = []
    page = {}
    while True:
        answer = ls.get_instance_snapshots(**page)
        listed += [s["name"] for s in answer.get("instanceSnapshots", [])]
        if not answer.get("nextPageToken"):
            break
        page = {"pageToken": answer["nextPageToken"]}
    assert snapshot in listed, f"GetInstanceSnapshots does not list the snapshot among {len(listed)} names"

    restored = ctx.unique_name("sim2real-lsrst-")
    ls.create_instances_from_snapshot(
        instanceNames=[restored], availabilityZone=zones[0], instanceSnapshotName=snapshot,
        bundleId=_BUNDLE, tags=label,
    )
    ctx.on_cleanup(lambda n=restored: _delete_instance(ls, n))
    _poll(lambda: _state(ls, restored), lambda s: s == "running", _budget_s(ctx, 600.0),
          "restored instance state 'running'")
    copy = ls.get_instance(instanceName=restored)["instance"]
    assert (copy["blueprintId"], copy["bundleId"]) == (_BLUEPRINT, _BUNDLE), (
        f"restored instance runs {copy['blueprintId']!r} on {copy['bundleId']!r}"
    )
    assert _state(ls, source) == "running", "the source instance left 'running' after the restore"

    ls.delete_instance_snapshot(instanceSnapshotName=snapshot)
    _gone(lambda: ls.get_instance_snapshot(instanceSnapshotName=snapshot), "NotFoundException")
    again = ctx.unique_name("sim2real-lsrst-")
    try:
        answer = ls.create_instances_from_snapshot(
            instanceNames=[again], availabilityZone=zones[0], instanceSnapshotName=snapshot,
            bundleId=_BUNDLE, tags=label,
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        ctx.on_cleanup(lambda n=again: _delete_instance(ls, n))
        raise AssertionError(f"a restore from the deleted snapshot was accepted: {answer['operations']!r}")
    assert code == "NotFoundException", f"a restore from the deleted snapshot gave code {code!r}"
    assert message.replace(snapshot, "<name>") == "The InstanceSnapshot does not exist: <name>", (
        f"a restore from the deleted snapshot gave message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
