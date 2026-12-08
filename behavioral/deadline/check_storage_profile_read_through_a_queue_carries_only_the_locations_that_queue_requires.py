"""storage-profile-read-through-a-queue-carries-only-the-locations-that-queue-requires."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-profile-read-through-a-queue-carries-only-the-locations-that-queue-requires"
GROUP = "storage-profiles"
SERVICES = ["deadline"]

_TAGS = {"sim2real": "queue-storage-profile-views"}
_ASSETS = {"name": "Assets", "path": "/mnt/assets", "type": "SHARED"}
_TEXTURES = {"name": "Textures", "path": "/mnt/textures", "type": "SHARED"}
_SCRATCH = {"name": "Scratch", "path": "/var/scratch", "type": "LOCAL"}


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


def _reap_farm_logs(ctx, farm_id: str):
    """Cleanup deleting the queue log groups the service opens under the farm, until two reads find none."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm_id}/"

    def reap() -> None:
        clean = 0
        for _ in range(15):
            names = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            clean = 0 if names else clean + 1
            if clean == 2:
                return
            for name in names:
                _teardown(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"{len(names)} queue log group(s) under the farm kept reappearing")

    return reap


def _resend_on_conflict(call) -> None:
    """Send a delete, resending with backoff while a dependant is still being released."""
    for attempt in range(8):
        try:
            call()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _names(locations) -> list[tuple[str, str, str]]:
    return sorted((loc["name"], loc["path"], loc["type"]) for loc in locations)


def _summaries(dl, farm_id, queue_id) -> dict[str, tuple[str, str]]:
    """storageProfileId -> (displayName, osFamily) for every profile the queue lists, across pages."""
    out, token = {}, None
    while True:
        page = dl.list_storage_profiles_for_queue(
            farmId=farm_id, queueId=queue_id, **({"nextToken": token} if token else {}))
        out.update({p["storageProfileId"]: (p["displayName"], p["osFamily"]) for p in page["storageProfiles"]})
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One storage profile read through two queues carries only the file system locations each queue
    requires, while the farm read carries all of them; requiring another location and renaming the
    profile show up in the queue views at once.
    """
    dl = ctx.client("deadline")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_TAGS)["farmId"]
    ctx.on_cleanup(_teardown(lambda: _resend_on_conflict(lambda: dl.delete_farm(farmId=farm_id)),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_reap_farm_logs(ctx, farm_id))

    sp = dl.create_storage_profile(farmId=farm_id, displayName=ctx.unique_name("sim2real-sp-"), osFamily="LINUX",
                                   fileSystemLocations=[_ASSETS, _TEXTURES, _SCRATCH])["storageProfileId"]
    assert sp.startswith("sp-") and len(sp) == 35, f"CreateStorageProfile returned a malformed id {sp!r}"
    ctx.on_cleanup(_teardown(lambda: _resend_on_conflict(
        lambda: dl.delete_storage_profile(farmId=farm_id, storageProfileId=sp)), "ResourceNotFoundException"))

    queues = {}
    for label, required in (("strict", ["Assets"]), ("open", [])):
        qid = dl.create_queue(farmId=farm_id, displayName=ctx.unique_name(f"sim2real-queue-{label}-"),
                              requiredFileSystemLocationNames=required, allowedStorageProfileIds=[sp],
                              tags=_TAGS)["queueId"]
        assert qid.startswith("queue-") and len(qid) == 38, f"CreateQueue returned a malformed id {qid!r}"

        def drop(q=qid) -> None:
            _resend_on_conflict(lambda: dl.delete_queue(farmId=farm_id, queueId=q))
            end = time.monotonic() + max(10.0, min(120.0, ctx.time_left() - 20.0))
            while True:
                try:
                    dl.get_queue(farmId=farm_id, queueId=q)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                        return
                    raise
                if time.monotonic() >= end:
                    raise AssertionError(f"queue {q} still readable after its delete")
                time.sleep(2)

        ctx.on_cleanup(_teardown(drop, "ResourceNotFoundException"))
        queues[label] = qid

    def view(label):
        return _names(dl.get_storage_profile_for_queue(
            farmId=farm_id, queueId=queues[label], storageProfileId=sp)["fileSystemLocations"])

    def farm_read():
        return dl.get_storage_profile(farmId=farm_id, storageProfileId=sp)

    def required_of(label) -> set[str]:
        return set(dl.get_queue(farmId=farm_id, queueId=queues[label]).get("requiredFileSystemLocationNames", []))

    everything = _names([_ASSETS, _TEXTURES, _SCRATCH])

    def expect_views(stage: str) -> None:
        """Each queue view equals the farm's locations filtered by that queue's live required names."""
        farm_view = _names(farm_read()["fileSystemLocations"])
        assert farm_view == everything, f"{stage}: the farm read carries {farm_view!r}"
        for label in queues:
            required = required_of(label)
            wanted = [loc for loc in farm_view if loc[0] in required]
            got = view(label)
            assert got == wanted, (
                f"{stage}: the {label} queue requiring {sorted(required)!r} serves {got!r}, not {wanted!r}")

    assert (required_of("strict"), required_of("open")) == ({"Assets"}, set()), (
        "GetQueue does not echo the required location names each queue was created with")
    expect_views("after create")

    dl.update_queue(farmId=farm_id, queueId=queues["strict"], requiredFileSystemLocationNamesToAdd=["Textures"])
    assert required_of("strict") == {"Assets", "Textures"}, "GetQueue does not show Textures as required"
    expect_views("after requiring Textures")

    renamed = ctx.unique_name("sim2real-sp-renamed-")
    dl.update_storage_profile(farmId=farm_id, storageProfileId=sp, displayName=renamed)
    stored = farm_read()
    assert (stored["displayName"], _names(stored["fileSystemLocations"])) == (renamed, everything), (
        f"after the rename the farm read shows {stored['displayName']!r} with {stored['fileSystemLocations']!r}")
    expect_views("after the rename")
    for label, qid in queues.items():
        listed = _summaries(dl, farm_id, qid)
        assert listed == {sp: (renamed, "LINUX")}, f"the {label} queue lists {listed!r} after the rename"
        one = dl.get_storage_profile_for_queue(farmId=farm_id, queueId=qid, storageProfileId=sp)
        assert (one["storageProfileId"], one["displayName"], one["osFamily"]) == (sp, renamed, "LINUX"), (
            f"the {label} queue serves name {one['displayName']!r} and osFamily {one['osFamily']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
