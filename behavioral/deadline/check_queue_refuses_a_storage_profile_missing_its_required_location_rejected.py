"""queue-refuses-a-storage-profile-missing-its-required-location-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-refuses-a-storage-profile-missing-its-required-location-rejected"
GROUP = "storage-profiles"
SERVICES = ["deadline"]

_TAGS = {"sim2real": "queue-storage-profiles"}
_REQUIRED = "Assets"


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


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call()`` raises; a success raises with what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _masked(message: str, **ids: str) -> str:
    """The message with each run-specific id replaced by ``<name>``, trailing blanks dropped."""
    for name, value in ids.items():
        message = message.replace(value, f"<{name}>")
    return message.rstrip()


def _expect_refusal(got: tuple[str, str], want: tuple[str, str], what: str) -> None:
    """Assert a refusal's (code, masked message) equals the expected template."""
    assert got == want, f"{what} gave {got!r}, expected {want!r}"


def _while_busy(call) -> None:
    """Send a delete, resending with backoff while its dependants are still being released."""
    for attempt in range(8):
        try:
            call()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _queue_ids(dl, farm_id, queue_id) -> set[str]:
    """Every storage profile id the queue lists, across pages."""
    ids, token = set(), None
    while True:
        page = dl.list_storage_profiles_for_queue(
            farmId=farm_id, queueId=queue_id, **({"nextToken": token} if token else {}))
        ids |= {p["storageProfileId"] for p in page["storageProfiles"]}
        token = page.get("nextToken")
        if not token:
            return ids


def _profile(dl, ctx, farm_id, name: str, locations: list[dict]) -> str:
    sp = dl.create_storage_profile(farmId=farm_id, displayName=ctx.unique_name(name), osFamily="LINUX",
                                   fileSystemLocations=locations)["storageProfileId"]
    assert sp.startswith("sp-") and len(sp) == 35, f"CreateStorageProfile returned a malformed id {sp!r}"
    ctx.on_cleanup(_teardown(lambda: _while_busy(lambda: dl.delete_storage_profile(
        farmId=farm_id, storageProfileId=sp)), "ResourceNotFoundException"))
    return sp


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A queue refuses to allow a storage profile lacking a file system location the queue requires,
    serves it through the queue only after UpdateStorageProfile adds that location, and then returns
    the updated name with only the location the queue requires, while the farm keeps both.
    """
    dl = ctx.client("deadline")

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=_TAGS)["farmId"]
    ctx.on_cleanup(_teardown(lambda: _while_busy(lambda: dl.delete_farm(farmId=farm_id)),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_reap_farm_logs(ctx, farm_id))

    assets = {"name": _REQUIRED, "path": "/mnt/assets", "type": "SHARED"}
    scratch = {"name": "Scratch", "path": "/var/scratch", "type": "LOCAL"}
    ready = _profile(dl, ctx, farm_id, "sim2real-sp-ready-", [assets])
    lacking = _profile(dl, ctx, farm_id, "sim2real-sp-lacking-", [scratch])

    queue_id = dl.create_queue(farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"),
                               requiredFileSystemLocationNames=[_REQUIRED], tags=_TAGS)["queueId"]

    def drop_queue() -> None:
        _while_busy(lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id))
        end = time.monotonic() + max(10.0, min(120.0, ctx.time_left() - 20.0))
        while True:
            try:
                dl.get_queue(farmId=farm_id, queueId=queue_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() >= end:
                raise AssertionError(f"queue {queue_id} still readable after its delete")
            time.sleep(2)

    ctx.on_cleanup(_teardown(drop_queue, "ResourceNotFoundException"))

    # Positive control: a profile defining the required location is allowed and served by the queue.
    dl.update_queue(farmId=farm_id, queueId=queue_id, allowedStorageProfileIdsToAdd=[ready])
    assert _queue_ids(dl, farm_id, queue_id) == {ready}, "the queue does not list the profile it just allowed"

    code, msg = _refusal(lambda: dl.update_queue(farmId=farm_id, queueId=queue_id,
                                                 allowedStorageProfileIdsToAdd=[lacking]))
    _expect_refusal((code, _masked(msg, sp=lacking)),
                    ("ValidationException", "Storage profile id: <sp> does not have required file system location."),
                    f"allowing a profile without {_REQUIRED!r}")

    # The refused update left the queue as it was.
    assert _queue_ids(dl, farm_id, queue_id) == {ready}, "the refused profile appears in the queue's list"
    assert dl.get_queue(farmId=farm_id, queueId=queue_id)["allowedStorageProfileIds"] == [ready], (
        "GetQueue shows the refused profile among allowedStorageProfileIds")
    code, msg = _refusal(lambda: dl.get_storage_profile_for_queue(farmId=farm_id, queueId=queue_id,
                                                                  storageProfileId=lacking))
    _expect_refusal((code, _masked(msg, sp=lacking, queue=queue_id)),
                    ("ValidationException", "Storage profile <sp> not in allowed list of storage profiles for <queue>"),
                    "reading the refused profile through the queue")

    # Restore: the profile gains the required location, and the identical update now succeeds.
    renamed = ctx.unique_name("sim2real-sp-fixed-")
    dl.update_storage_profile(farmId=farm_id, storageProfileId=lacking, displayName=renamed,
                              fileSystemLocationsToAdd=[assets])
    dl.update_queue(farmId=farm_id, queueId=queue_id, allowedStorageProfileIdsToAdd=[lacking])
    assert _queue_ids(dl, farm_id, queue_id) == {ready, lacking}, "the repaired profile is not listed by the queue"

    seen = dl.get_storage_profile_for_queue(farmId=farm_id, queueId=queue_id, storageProfileId=lacking)
    assert (seen["storageProfileId"], seen["displayName"], seen["osFamily"]) == (lacking, renamed, "LINUX"), (
        f"the queue serves name {seen['displayName']!r} and osFamily {seen['osFamily']!r}, "
        "not the updated profile")
    through_queue = sorted((loc["name"], loc["path"], loc["type"]) for loc in seen["fileSystemLocations"])
    stored = dl.get_storage_profile(farmId=farm_id, storageProfileId=lacking)
    in_farm = sorted((loc["name"], loc["path"], loc["type"]) for loc in stored["fileSystemLocations"])
    assert (through_queue, in_farm) == (
        [(_REQUIRED, "/mnt/assets", "SHARED")],
        [(_REQUIRED, "/mnt/assets", "SHARED"), ("Scratch", "/var/scratch", "LOCAL")],
    ), f"locations through the queue {through_queue!r}, in the farm {in_farm!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
